//! Lightweight reachability for dependency findings: does the scanned
//! source use the vulnerable package, or the functions the advisory names
//! (Go `imports[].symbols`, RustSec `affects.functions`)? Python, npm and
//! Maven are checked at import level (Maven only ever reports use).
//!
//! This is a source search, not call-graph analysis. A referenced symbol is
//! strong evidence; its absence is weaker (the dependency's own code, or
//! another dependency, may still call it), so `not_imported` is only claimed
//! for direct dependencies and only lowers priority, never removes a finding.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use crate::model::{Finding, Location, Reachability, ReachabilityStatus};
use crate::scanners::code::walk;

const MAX_EVIDENCE: usize = 3;

/// Go import path → local identifier for one file.
pub fn go_imports(src: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut add = |spec: &str| {
        let spec = spec.split("//").next().unwrap_or("").trim();
        let Some(q) = spec.find('"') else { return };
        let alias = spec[..q].trim();
        let path = spec[q + 1..].split('"').next().unwrap_or("");
        if path.is_empty() || alias == "_" {
            return;
        }
        let local = if alias.is_empty() || alias == "." {
            // Module majors (`/v2`) and dashes are not part of the package name.
            let mut segs = path.rsplit('/');
            let mut last = segs.next().unwrap_or(path);
            if last.len() > 1
                && last.starts_with('v')
                && last[1..].chars().all(|c| c.is_ascii_digit())
            {
                last = segs.next().unwrap_or(last);
            }
            last.trim_start_matches("go-").replace(['-', '.'], "_")
        } else {
            alias.to_string()
        };
        out.insert(path.to_string(), local);
    };
    let mut in_block = false;
    for line in src.lines() {
        let t = line.trim();
        if in_block {
            if t.starts_with(')') {
                in_block = false;
            } else {
                add(t);
            }
        } else if let Some(rest) = t.strip_prefix("import") {
            let rest = rest.trim();
            if rest.starts_with('(') {
                in_block = true;
            } else {
                add(rest);
            }
        }
    }
    out
}

/// Direct requirements of a go.mod (lines not marked `// indirect`).
pub fn go_direct(go_mod: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_block = false;
    for line in go_mod.lines() {
        let t = line.trim();
        let req = if in_block {
            if t.starts_with(')') {
                in_block = false;
                continue;
            }
            t
        } else if let Some(r) = t.strip_prefix("require") {
            let r = r.trim();
            if r.starts_with('(') {
                in_block = true;
                continue;
            }
            r
        } else {
            continue;
        };
        if !req.contains("// indirect")
            && let Some(m) = req.split_whitespace().next()
        {
            out.insert(m.to_string());
        }
    }
    out
}

/// Direct dependencies named in a Cargo.toml (`[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]`, target tables), with
/// `package = "..."` renames resolved to the crate name.
pub fn cargo_direct(toml_text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(v) = toml_text.parse::<toml::Table>() else {
        return out;
    };
    let mut tables = vec![&v];
    if let Some(t) = v.get("target").and_then(|t| t.as_table()) {
        tables.extend(t.values().filter_map(|x| x.as_table()));
    }
    for t in tables {
        for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
            for (name, spec) in t.get(key).and_then(|d| d.as_table()).into_iter().flatten() {
                let real = spec.get("package").and_then(|p| p.as_str()).unwrap_or(name);
                out.insert(real.to_string());
            }
        }
    }
    out
}

type DirectParser = fn(&str) -> BTreeSet<String>;

struct Source {
    rel: String,
    text: String,
}

fn identifier_at(text: &str, needle: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = text[from..].find(needle) {
        let at = from + i;
        let before = text[..at].chars().next_back();
        let after = text[at + needle.len()..].chars().next();
        let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !ident(before) && !ident(after) {
            return Some(at);
        }
        from = at + needle.len();
    }
    None
}

fn line_of(text: &str, at: usize) -> usize {
    text[..at].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Go: is any of the advisory's import paths imported, and are its symbols
/// (`Func`, `Type.Method`) referenced as `pkg.Func` / `.Method(`?
fn go_reach(files: &[Source], module: &str, symbols: &[String]) -> Option<Reachability> {
    let mut by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for s in symbols {
        match s.split_once('#') {
            Some((p, sym)) => by_path.entry(p).or_default().push(sym),
            None => {
                by_path.entry(s.as_str()).or_default();
            }
        }
    }
    if by_path.is_empty() {
        by_path.insert(module, Vec::new());
    }
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        let imports = go_imports(&f.text);
        for (path, syms) in &by_path {
            let Some(local) = imports.get(*path) else {
                continue;
            };
            imported = true;
            for sym in syms {
                let needle = match sym.split_once('.') {
                    // Methods are called on values, not the package name.
                    Some((_, method)) => format!(".{method}("),
                    None => format!("{local}.{sym}"),
                };
                let found = if needle.starts_with('.') {
                    f.text.find(&needle)
                } else {
                    identifier_at(&f.text, &needle)
                };
                if let Some(at) = found
                    && evidence.len() < MAX_EVIDENCE
                {
                    evidence.push(format!("{}:{} ({sym})", f.rel, line_of(&f.text, at)));
                }
            }
        }
    }
    status(imported, evidence)
}

/// Rust: `crate::path::function` → is the crate used, and does the last
/// path segment appear with its parent (`Type::function` or `module::function`)?
fn rust_reach(files: &[Source], krate: &str, symbols: &[String]) -> Option<Reachability> {
    let ident = krate.replace('-', "_");
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        if identifier_at(&f.text, &format!("{ident}::")).is_none()
            && identifier_at(&f.text, &format!("use {ident}")).is_none()
            && identifier_at(&f.text, &format!("extern crate {ident}")).is_none()
        {
            continue;
        }
        imported = true;
        for s in symbols {
            let segs: Vec<&str> = s.split("::").collect();
            let Some(func) = segs.last() else { continue };
            let parent = segs.len().checked_sub(2).map(|i| segs[i]);
            let candidates = [
                parent.map(|p| format!("{p}::{func}")),
                Some(format!(".{func}(")),
            ];
            for c in candidates.iter().flatten() {
                if let Some(at) = f.text.find(c.as_str())
                    && evidence.len() < MAX_EVIDENCE
                {
                    evidence.push(format!("{}:{} ({s})", f.rel, line_of(&f.text, at)));
                    break;
                }
            }
        }
    }
    status(imported, evidence)
}

fn status(imported: bool, evidence: Vec<String>) -> Option<Reachability> {
    let status = if !evidence.is_empty() {
        ReachabilityStatus::Referenced
    } else if imported {
        ReachabilityStatus::Imported
    } else {
        ReachabilityStatus::NotImported
    };
    Some(Reachability {
        status,
        evidence,
        call_path: None,
    })
}

fn collect(roots: &[PathBuf], exts: &[&str]) -> Vec<Source> {
    let mut out = Vec::new();
    for root in roots {
        for path in walk::files(root, false) {
            if !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| exts.contains(&e))
            {
                continue;
            }
            let rel = walk::display(root, &path);
            if rel.split('/').any(|c| {
                matches!(
                    c,
                    "vendor" | "target" | "testdata" | "node_modules" | "site-packages"
                )
            }) {
                continue;
            }
            if let Some(text) = walk::read_text(&path) {
                out.push(Source { rel, text });
            }
        }
    }
    out
}

fn direct_deps(roots: &[PathBuf], manifests: &[(&str, DirectParser)]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for root in roots {
        for path in walk::inventory_files(root, false) {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            for (file, parse) in manifests {
                if name == *file
                    && let Some(t) = walk::read_text(&path)
                {
                    out.extend(parse(&t));
                }
            }
        }
    }
    out
}

/// Sets `reachability` on Go, crates.io, PyPI, npm and Maven findings from
/// source under `roots`. Findings from images or binaries (no source) are
/// left alone.
pub fn annotate(findings: &mut [Finding], roots: &[PathBuf]) {
    const ECOS: [&str; 8] = [
        "Go",
        "crates.io",
        "PyPI",
        "npm",
        "Maven",
        "Packagist",
        "RubyGems",
        "NuGet",
    ];
    let wanted = findings
        .iter()
        .any(|f| f.scanner == "deps" && f.ecosystem.as_deref().is_some_and(|e| ECOS.contains(&e)));
    if roots.is_empty() || !wanted {
        return;
    }
    let mut cache: HashMap<&str, (Vec<Source>, BTreeSet<String>)> = HashMap::new();
    let mut graphs: HashMap<&str, crate::callgraph::Graph> = HashMap::new();
    for f in findings.iter_mut() {
        if f.scanner != "deps" {
            continue;
        }
        let Location::Package { name, .. } = &f.location else {
            continue;
        };
        let (eco, exts, manifests): (&str, &[&str], &[(&str, DirectParser)]) =
            match f.ecosystem.as_deref() {
                Some("Go") => ("Go", &["go"], &[("go.mod", go_direct)]),
                Some("crates.io") => ("crates.io", &["rs"], &[("Cargo.toml", cargo_direct)]),
                Some("PyPI") => (
                    "PyPI",
                    &["py"],
                    &[
                        ("requirements.txt", python_requirements_direct),
                        ("pyproject.toml", pyproject_direct),
                    ],
                ),
                Some("npm") => (
                    "npm",
                    &[
                        "js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "vue", "svelte",
                    ],
                    &[("package.json", npm_direct)],
                ),
                // Java packages do not map reliably to Maven coordinates, so
                // Maven never claims absence (no direct-dependency list).
                Some("Maven") => ("Maven", &["java", "kt", "scala", "groovy"], &[]),
                // PHP namespaces, Ruby require paths (and Bundler.require) and
                // .NET namespaces don't map reliably to package names either:
                // these only ever report use.
                Some("Packagist") => ("Packagist", &["php"], &[]),
                Some("RubyGems") => ("RubyGems", &["rb", "rake", "gemspec"], &[]),
                Some("NuGet") => ("NuGet", &["cs", "fs", "vb", "cshtml", "razor"], &[]),
                _ => continue,
            };
        let (files, direct) = cache
            .entry(eco)
            .or_insert_with(|| (collect(roots, exts), direct_deps(roots, manifests)));
        let r = match eco {
            "Go" => go_reach(files, name, &f.vulnerable_symbols),
            "crates.io" => rust_reach(files, name, &f.vulnerable_symbols),
            "PyPI" => python_reach(files, name, &f.vulnerable_symbols),
            "npm" => npm_reach(files, name, &f.vulnerable_symbols),
            "Packagist" => php_reach(files, name, &f.vulnerable_symbols),
            "RubyGems" => ruby_reach(files, name, &f.vulnerable_symbols),
            "NuGet" => nuget_reach(files, name, &f.vulnerable_symbols),
            _ => maven_reach(files, name, &f.vulnerable_symbols),
        };
        // Absence only means something for a direct dependency.
        let direct_key = match eco {
            "PyPI" => pypi_normalize(name),
            _ => name.clone(),
        };
        let mut r = r.filter(|r| {
            r.status != ReachabilityStatus::NotImported
                || (direct.contains(&direct_key) && absence_trusted(eco, name))
        });
        let lang = match eco {
            "Go" => Some(crate::callgraph::Lang::Go),
            "crates.io" => Some(crate::callgraph::Lang::Rust),
            "PyPI" => Some(crate::callgraph::Lang::Python),
            "npm" => Some(crate::callgraph::Lang::Js),
            _ => None,
        };
        if let (Some(lang), Some(r)) = (lang, r.as_mut())
            && r.status == ReachabilityStatus::Referenced
        {
            let pairs: Vec<(&str, &str)> = files
                .iter()
                .map(|s| (s.rel.as_str(), s.text.as_str()))
                .collect();
            let graph = graphs
                .entry(eco)
                .or_insert_with(|| crate::callgraph::Graph::build(lang, &pairs));
            r.call_path = crate::callgraph::call_path(graph, &pairs, &r.evidence);
        }
        f.reachability = r;
    }
}

// ------------------------------------------------- Python / npm / Maven --

/// PEP 503 name normalization.
fn pypi_normalize(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        let c = c.to_ascii_lowercase();
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Distributions whose import name differs from the distribution name.
const PYPI_IMPORTS: &[(&str, &[&str])] = &[
    ("pyyaml", &["yaml"]),
    ("pillow", &["PIL"]),
    ("beautifulsoup4", &["bs4"]),
    ("scikit-learn", &["sklearn"]),
    ("opencv-python", &["cv2"]),
    ("opencv-python-headless", &["cv2"]),
    ("python-dateutil", &["dateutil"]),
    ("pyjwt", &["jwt"]),
    ("pycryptodome", &["Crypto"]),
    ("pycryptodomex", &["Cryptodome"]),
    ("protobuf", &["google.protobuf"]),
    ("python-multipart", &["multipart", "python_multipart"]),
    ("pyopenssl", &["OpenSSL"]),
    ("attrs", &["attr", "attrs"]),
    ("setuptools", &["setuptools", "pkg_resources"]),
    ("msgpack-python", &["msgpack"]),
    ("python-jose", &["jose"]),
    ("dnspython", &["dns"]),
    ("gitpython", &["git"]),
    ("pymysql", &["pymysql"]),
    ("mysql-connector-python", &["mysql.connector"]),
    ("psycopg2-binary", &["psycopg2"]),
    ("django-rest-framework", &["rest_framework"]),
    ("djangorestframework", &["rest_framework"]),
    ("ruamel-yaml", &["ruamel.yaml"]),
    ("pywin32", &["win32api", "win32con", "pywintypes"]),
];

/// Import names to look for, and whether they are known (from the table or
/// a name with no prefix/suffix to strip) rather than guessed.
fn pypi_import_names(name: &str) -> (Vec<String>, bool) {
    let norm = pypi_normalize(name);
    if let Some((_, names)) = PYPI_IMPORTS.iter().find(|(d, _)| *d == norm) {
        return (names.iter().map(|s| s.to_string()).collect(), true);
    }
    let base = norm.replace('-', "_");
    let mut names = vec![base.clone()];
    for (pre, suf) in [
        ("python_", ""),
        ("py", ""),
        ("", "_python"),
        ("django_", ""),
    ] {
        if let Some(rest) = base.strip_prefix(pre).and_then(|r| r.strip_suffix(suf))
            && !rest.is_empty()
            && rest != base
        {
            names.push(rest.to_string());
        }
    }
    // Namespace-style distributions (`google-cloud-storage`) import as
    // `google.cloud.storage`.
    if norm.contains('-') {
        names.push(norm.replace('-', "."));
    }
    (names, false)
}

/// Absence is only claimed when the import name is known.
fn absence_trusted(eco: &str, name: &str) -> bool {
    match eco {
        "PyPI" => {
            let norm = pypi_normalize(name);
            !norm.contains('-') || pypi_import_names(name).1
        }
        "Maven" | "Packagist" | "RubyGems" | "NuGet" => false,
        _ => true,
    }
}

/// Top-level modules imported by a Python file (`import a.b`, `from a.b import c`).
fn python_imports(src: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let t = line.trim_start();
        let mods: Vec<&str> = if let Some(r) = t.strip_prefix("import ") {
            r.split(',')
                .map(|m| m.split_whitespace().next().unwrap_or(""))
                .collect()
        } else if let Some(r) = t.strip_prefix("from ") {
            r.split_whitespace().next().into_iter().collect()
        } else {
            continue;
        };
        for m in mods {
            if !m.is_empty() && !m.starts_with('.') {
                out.push((m.to_string(), i + 1));
            }
        }
    }
    out
}

/// Referenced symbols from an advisory (`module.func`, `Class.method`): the
/// last segment called as `name(`.
fn symbol_evidence(f: &Source, symbols: &[String], evidence: &mut Vec<String>) {
    for s in symbols {
        let last = s.rsplit(['.', ':', '#']).next().unwrap_or(s);
        if last.is_empty() {
            continue;
        }
        let mut from = 0;
        while let Some(i) = identifier_at(&f.text[from..], last) {
            let at = from + i;
            from = at + last.len();
            if f.text[from..].trim_start().starts_with('(') {
                if evidence.len() < MAX_EVIDENCE {
                    evidence.push(format!("{}:{} ({s})", f.rel, line_of(&f.text, at)));
                }
                break;
            }
        }
    }
}

fn python_reach(files: &[Source], dist: &str, symbols: &[String]) -> Option<Reachability> {
    let (names, _) = pypi_import_names(dist);
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        let hit = python_imports(&f.text).into_iter().any(|(m, _)| {
            names
                .iter()
                .any(|n| m == *n || m.starts_with(&format!("{n}.")))
        });
        if hit {
            imported = true;
            symbol_evidence(f, symbols, &mut evidence);
        }
    }
    status(imported, evidence)
}

/// Package specifiers a JS/TS file imports or requires.
fn js_specifiers(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["from ", "require(", "import(", "import "] {
        let mut from = 0;
        while let Some(i) = src[from..].find(key) {
            let at = from + i + key.len();
            from = at;
            let rest = src[at..].trim_start();
            let Some(q) = rest
                .chars()
                .next()
                .filter(|c| matches!(c, '\'' | '"' | '`'))
            else {
                continue;
            };
            if let Some(end) = rest[1..].find(q) {
                out.push(rest[1..1 + end].to_string());
            }
        }
    }
    out
}

fn npm_reach(files: &[Source], pkg: &str, symbols: &[String]) -> Option<Reachability> {
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        let hit = js_specifiers(&f.text)
            .iter()
            .any(|s| s == pkg || s.starts_with(&format!("{pkg}/")));
        if hit {
            imported = true;
            symbol_evidence(f, symbols, &mut evidence);
        }
    }
    status(imported, evidence)
}

/// Maven `group:artifact`: an `import` under the group id counts as use.
/// Never reports absence (see `absence_trusted`).
fn maven_reach(files: &[Source], coord: &str, symbols: &[String]) -> Option<Reachability> {
    let group = coord.split(':').next().unwrap_or(coord);
    let needle = format!("import {group}.");
    let static_needle = format!("import static {group}.");
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        if f.text.contains(&needle) || f.text.contains(&static_needle) {
            imported = true;
            symbol_evidence(f, symbols, &mut evidence);
        }
    }
    if imported {
        status(true, evidence)
    } else {
        None
    }
}

/// Use-only result: `imported`/`referenced` when any file matches, else no claim.
fn use_only(
    files: &[Source],
    symbols: &[String],
    uses: impl Fn(&str) -> bool,
) -> Option<Reachability> {
    let mut imported = false;
    let mut evidence = Vec::new();
    for f in files {
        if uses(&f.text) {
            imported = true;
            symbol_evidence(f, symbols, &mut evidence);
        }
    }
    imported.then(|| status(true, evidence)).flatten()
}

/// Lower-cased letters and digits only (`guzzle-http` == `GuzzleHttp`).
fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Packagist `vendor/package`: a `use` / fully-qualified name whose first
/// namespace segment matches the vendor or package (case and dashes ignored).
fn php_reach(files: &[Source], pkg: &str, symbols: &[String]) -> Option<Reachability> {
    let (vendor, package) = pkg.split_once('/').unwrap_or((pkg, pkg));
    let keys = [squash(vendor), squash(package)];
    use_only(files, symbols, |text| {
        text.lines().any(|l| {
            let t = l.trim_start();
            let Some(rest) = t.strip_prefix("use ") else {
                return false;
            };
            let rest = rest
                .trim_start_matches("function ")
                .trim_start_matches("const ");
            let first = rest
                .trim_start_matches('\\')
                .split('\\')
                .next()
                .unwrap_or("");
            keys.iter().any(|k| !k.is_empty() && squash(first) == *k)
        })
    })
}

/// RubyGems: `require "gem"` or `require "gem/..."` (dashes may become
/// slashes or underscores).
fn ruby_reach(files: &[Source], gem: &str, symbols: &[String]) -> Option<Reachability> {
    let paths = [
        gem.to_string(),
        gem.replace('-', "/"),
        gem.replace('-', "_"),
    ];
    use_only(files, symbols, |text| {
        text.lines().any(|l| {
            let t = l.trim_start();
            let Some(rest) = t
                .strip_prefix("require ")
                .or_else(|| t.strip_prefix("require("))
                .or_else(|| t.strip_prefix("gem "))
            else {
                return false;
            };
            let rest = rest.trim_start();
            let Some(q) = rest.chars().next().filter(|c| matches!(c, '\'' | '"')) else {
                return false;
            };
            let Some(end) = rest[1..].find(q) else {
                return false;
            };
            let req = &rest[1..1 + end];
            paths
                .iter()
                .any(|p| req == p || req.starts_with(&format!("{p}/")))
        })
    })
}

/// NuGet: `using Id;` / `using Id.Sub;` (also `open` in F#, `Imports` in VB).
fn nuget_reach(files: &[Source], id: &str, symbols: &[String]) -> Option<Reachability> {
    let id_lower = id.to_ascii_lowercase();
    use_only(files, symbols, |text| {
        text.lines().any(|l| {
            let t = l.trim_start();
            let Some(rest) = t
                .strip_prefix("using ")
                .or_else(|| t.strip_prefix("global using "))
                .or_else(|| t.strip_prefix("open "))
                .or_else(|| t.strip_prefix("Imports "))
            else {
                return false;
            };
            let rest = rest.trim_start_matches("static ");
            let ns = rest
                .split(|c: char| c == ';' || c == '=' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            ns == id_lower || ns.starts_with(&format!("{id_lower}."))
        })
    })
}

/// Direct requirements in a requirements.txt (normalized names).
pub fn python_requirements_direct(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty() && !l.starts_with('-'))
        .filter_map(|l| {
            let end = l
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.')))
                .unwrap_or(l.len());
            (end > 0).then(|| pypi_normalize(&l[..end]))
        })
        .collect()
}

/// Direct dependencies in pyproject.toml (PEP 621 and Poetry).
pub fn pyproject_direct(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(v) = text.parse::<toml::Table>() else {
        return out;
    };
    let project = v.get("project");
    let mut reqs: Vec<&str> = project
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str())
        .collect();
    for group in project
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(|d| d.as_table())
        .into_iter()
        .flat_map(|t| t.values())
    {
        reqs.extend(
            group
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str()),
        );
    }
    out.extend(python_requirements_direct(&reqs.join("\n")));
    let poetry = v.get("tool").and_then(|t| t.get("poetry"));
    for key in ["dependencies", "dev-dependencies"] {
        for name in poetry
            .and_then(|p| p.get(key))
            .and_then(|d| d.as_table())
            .into_iter()
            .flat_map(|t| t.keys())
        {
            if name != "python" {
                out.insert(pypi_normalize(name));
            }
        }
    }
    out
}

/// Direct dependencies in a package.json.
pub fn npm_direct(text: &str) -> BTreeSet<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return BTreeSet::new();
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|k| v.get(k).and_then(|d| d.as_object()))
    .flat_map(|o| o.keys().cloned())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(rel: &str, text: &str) -> Source {
        Source {
            rel: rel.into(),
            text: text.into(),
        }
    }

    #[test]
    fn go_import_parsing() {
        let m = go_imports(
            "package main\nimport (\n  \"fmt\"\n  y \"gopkg.in/yaml.v3\"\n  _ \"embed\"\n  \"github.com/x/go-thing/v2\"\n)\nimport \"golang.org/x/net/html\"\n",
        );
        assert_eq!(m["fmt"], "fmt");
        assert_eq!(m["gopkg.in/yaml.v3"], "y");
        assert_eq!(m["github.com/x/go-thing/v2"], "thing");
        assert_eq!(m["golang.org/x/net/html"], "html");
        assert!(!m.contains_key("embed"));
    }

    #[test]
    fn go_reachability_levels() {
        let files = [src(
            "main.go",
            "package main\nimport \"golang.org/x/net/html\"\nfunc f() {\n  html.Parse(r)\n}\n",
        )];
        let syms = vec!["golang.org/x/net/html#Parse".to_string()];
        let r = go_reach(&files, "golang.org/x/net", &syms).unwrap();
        assert_eq!(r.status, ReachabilityStatus::Referenced);
        assert_eq!(r.evidence, vec!["main.go:4 (Parse)"]);
        let other = vec!["golang.org/x/net/html#Render".to_string()];
        assert_eq!(
            go_reach(&files, "golang.org/x/net", &other).unwrap().status,
            ReachabilityStatus::Imported
        );
        let unused = vec!["golang.org/x/net/http2#Server.ServeConn".to_string()];
        assert_eq!(
            go_reach(&files, "golang.org/x/net", &unused)
                .unwrap()
                .status,
            ReachabilityStatus::NotImported
        );
        // `html.ParseFragment` is not `html.Parse`.
        let files2 = [src(
            "a.go",
            "import \"golang.org/x/net/html\"\nhtml.ParseFragment(x)\n",
        )];
        assert_eq!(
            go_reach(&files2, "golang.org/x/net", &syms).unwrap().status,
            ReachabilityStatus::Imported
        );
    }

    #[test]
    fn rust_reachability_levels() {
        let files = [src(
            "src/main.rs",
            "use hyper::Client;\nfn main() { let c = Client::new(); c.request(req); }\n",
        )];
        let r = rust_reach(&files, "hyper", &["hyper::client::Client::request".into()]).unwrap();
        assert_eq!(r.status, ReachabilityStatus::Referenced);
        let n = rust_reach(
            &files,
            "openssl",
            &["openssl::ssl::SslConnector::connect".into()],
        )
        .unwrap();
        assert_eq!(n.status, ReachabilityStatus::NotImported);
    }

    #[test]
    fn direct_dependency_parsing() {
        let d = go_direct(
            "module x\nrequire (\n  golang.org/x/net v0.1.0\n  github.com/a/b v1.0.0 // indirect\n)\nrequire github.com/c/d v1.2.3\n",
        );
        assert!(d.contains("golang.org/x/net") && d.contains("github.com/c/d"));
        assert!(!d.contains("github.com/a/b"));
        let c = cargo_direct(
            "[dependencies]\nserde = \"1\"\nssl = { package = \"openssl\", version = \"0.10\" }\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
        );
        assert!(c.contains("serde") && c.contains("openssl") && c.contains("libc"));
        assert!(!c.contains("ssl"));
    }

    #[test]
    fn annotate_only_claims_absence_for_direct_deps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module x\nrequire golang.org/x/net v0.1.0\nrequire golang.org/x/text v0.3.0 // indirect\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("main.go"), "package main\nimport \"fmt\"\n").unwrap();
        let mk = |name: &str| {
            let mut f = Finding::new(
                "deps",
                format!("GO-{name}"),
                crate::model::Category::Vulnerability,
                crate::model::Severity::High,
                "t",
                Location::Package {
                    name: name.into(),
                    version: "0.1.0".into(),
                    target: "go.mod".into(),
                },
            )
            .ecosystem("Go");
            f.vulnerable_symbols = vec![format!("{name}/html#Parse")];
            f
        };
        let mut fs = vec![mk("golang.org/x/net"), mk("golang.org/x/text")];
        annotate(&mut fs, &[dir.path().to_path_buf()]);
        assert_eq!(
            fs[0].reachability.as_ref().unwrap().status,
            ReachabilityStatus::NotImported
        );
        assert!(
            fs[1].reachability.is_none(),
            "indirect: absence proves nothing"
        );
    }

    fn pkg(eco: &str, name: &str) -> Finding {
        Finding::new(
            "deps",
            format!("X-{name}"),
            crate::model::Category::Vulnerability,
            crate::model::Severity::High,
            "t",
            Location::Package {
                name: name.into(),
                version: "1.0.0".into(),
                target: "lock".into(),
            },
        )
        .ecosystem(eco)
    }

    fn status_of(f: &Finding) -> Option<ReachabilityStatus> {
        f.reachability.as_ref().map(|r| r.status)
    }

    #[test]
    fn python_reachability() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::write(
            p.join("requirements.txt"),
            "PyYAML==5.3\nrequests>=2 # http\nflask\ngoogle-cloud-storage\n-r other.txt\n",
        )
        .unwrap();
        std::fs::write(
            p.join("app.py"),
            "import os, yaml\nfrom requests.adapters import HTTPAdapter\ndata = yaml.load(s)\n",
        )
        .unwrap();
        let mut y = pkg("PyPI", "PyYAML");
        y.vulnerable_symbols = vec!["yaml.load".into()];
        let mut fs = vec![
            y,
            pkg("PyPI", "requests"),
            pkg("PyPI", "Flask"),
            pkg("PyPI", "google-cloud-storage"),
            pkg("PyPI", "urllib3"),
        ];
        annotate(&mut fs, &[p.to_path_buf()]);
        assert_eq!(status_of(&fs[0]), Some(ReachabilityStatus::Referenced));
        assert_eq!(status_of(&fs[1]), Some(ReachabilityStatus::Imported));
        assert_eq!(status_of(&fs[2]), Some(ReachabilityStatus::NotImported));
        assert_eq!(
            status_of(&fs[3]),
            None,
            "guessed import name: no absence claim"
        );
        assert_eq!(
            status_of(&fs[4]),
            None,
            "transitive: absence proves nothing"
        );
    }

    #[test]
    fn npm_reachability() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::write(
            p.join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.0","@scope/pkg":"1.0.0","left-pad":"1"}}"#,
        )
        .unwrap();
        std::fs::create_dir(p.join("src")).unwrap();
        std::fs::write(
            p.join("src/a.ts"),
            "import { template } from 'lodash';\nconst s = require(\"@scope/pkg/sub\");\ntemplate(x);\n",
        )
        .unwrap();
        let mut l = pkg("npm", "lodash");
        l.vulnerable_symbols = vec!["lodash.template".into()];
        let mut fs = vec![
            l,
            pkg("npm", "@scope/pkg"),
            pkg("npm", "left-pad"),
            pkg("npm", "lodash-es"),
        ];
        annotate(&mut fs, &[p.to_path_buf()]);
        assert_eq!(status_of(&fs[0]), Some(ReachabilityStatus::Referenced));
        assert_eq!(status_of(&fs[1]), Some(ReachabilityStatus::Imported));
        assert_eq!(status_of(&fs[2]), Some(ReachabilityStatus::NotImported));
        assert_eq!(status_of(&fs[3]), None);
    }

    #[test]
    fn maven_reports_use_but_never_absence() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::write(
            p.join("App.java"),
            "import org.apache.logging.log4j.LogManager;\nclass App {}\n",
        )
        .unwrap();
        let mut fs = vec![
            pkg("Maven", "org.apache.logging.log4j:log4j-core"),
            pkg("Maven", "com.fasterxml.jackson.core:jackson-databind"),
        ];
        annotate(&mut fs, &[p.to_path_buf()]);
        assert_eq!(status_of(&fs[0]), Some(ReachabilityStatus::Imported));
        assert_eq!(status_of(&fs[1]), None);
    }

    #[test]
    fn pyproject_and_requirement_parsing() {
        let d = pyproject_direct(
            "[project]\ndependencies = [\"Django>=4\", \"ruamel.yaml\"]\n[tool.poetry.dependencies]\npython = \"^3.11\"\nPyJWT = \"*\"\n",
        );
        assert_eq!(
            d.into_iter().collect::<Vec<_>>(),
            vec!["django", "pyjwt", "ruamel-yaml"]
        );
    }

    #[test]
    fn php_ruby_nuget_report_use_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        std::fs::write(
            p.join("a.php"),
            "<?php\nuse GuzzleHttp\\Client;\n$c = new Client();\n",
        )
        .unwrap();
        std::fs::write(
            p.join("b.rb"),
            "require 'net/http'\nrequire \"nokogiri\"\nNokogiri::HTML(x)\n",
        )
        .unwrap();
        std::fs::write(
            p.join("C.cs"),
            "using Newtonsoft.Json.Linq;\nvar o = JObject.Parse(s);\n",
        )
        .unwrap();
        let mut cs = pkg("NuGet", "Newtonsoft.Json");
        cs.vulnerable_symbols = vec!["JObject.Parse".into()];
        let mut fs = vec![
            pkg("Packagist", "guzzlehttp/guzzle"),
            pkg("Packagist", "monolog/monolog"),
            pkg("RubyGems", "nokogiri"),
            pkg("RubyGems", "rack"),
            cs,
            pkg("NuGet", "Serilog"),
        ];
        annotate(&mut fs, &[p.to_path_buf()]);
        assert_eq!(status_of(&fs[0]), Some(ReachabilityStatus::Imported));
        assert_eq!(status_of(&fs[1]), None);
        assert_eq!(status_of(&fs[2]), Some(ReachabilityStatus::Imported));
        assert_eq!(status_of(&fs[3]), None);
        assert_eq!(status_of(&fs[4]), Some(ReachabilityStatus::Referenced));
        assert_eq!(status_of(&fs[5]), None);
    }
}
