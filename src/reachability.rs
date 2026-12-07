//! Lightweight reachability for dependency findings: does the scanned
//! source use the vulnerable package, or the functions the advisory names
//! (Go `imports[].symbols`, RustSec `affects.functions`)?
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
    Some(Reachability { status, evidence })
}

fn collect(roots: &[PathBuf], ext: &str) -> Vec<Source> {
    let mut out = Vec::new();
    for root in roots {
        for path in walk::files(root, false) {
            if path.extension().and_then(|e| e.to_str()) != Some(ext) {
                continue;
            }
            let rel = walk::display(root, &path);
            if rel
                .split('/')
                .any(|c| matches!(c, "vendor" | "target" | "testdata"))
            {
                continue;
            }
            if let Some(text) = walk::read_text(&path) {
                out.push(Source { rel, text });
            }
        }
    }
    out
}

fn direct_deps(
    roots: &[PathBuf],
    file: &str,
    parse: fn(&str) -> BTreeSet<String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for root in roots {
        for path in walk::inventory_files(root, false) {
            if path.file_name().and_then(|n| n.to_str()) == Some(file)
                && let Some(t) = walk::read_text(&path)
            {
                out.extend(parse(&t));
            }
        }
    }
    out
}

/// Sets `reachability` on Go and crates.io findings from source under
/// `roots`. Findings from images or binaries (no source) are left alone.
pub fn annotate(findings: &mut [Finding], roots: &[PathBuf]) {
    let wants = |eco: &str| {
        findings
            .iter()
            .any(|f| f.ecosystem.as_deref() == Some(eco) && f.scanner == "deps")
    };
    if roots.is_empty() || (!wants("Go") && !wants("crates.io")) {
        return;
    }
    let mut cache: HashMap<&str, (Vec<Source>, BTreeSet<String>)> = HashMap::new();
    for f in findings.iter_mut() {
        if f.scanner != "deps" {
            continue;
        }
        let Location::Package { name, .. } = &f.location else {
            continue;
        };
        let (eco, ext, manifest, parse): (&str, &str, &str, DirectParser) =
            match f.ecosystem.as_deref() {
                Some("Go") => ("Go", "go", "go.mod", go_direct),
                Some("crates.io") => ("crates.io", "rs", "Cargo.toml", cargo_direct),
                _ => continue,
            };
        let (files, direct) = cache
            .entry(eco)
            .or_insert_with(|| (collect(roots, ext), direct_deps(roots, manifest, parse)));
        let r = match eco {
            "Go" => go_reach(files, name, &f.vulnerable_symbols),
            _ => rust_reach(files, name, &f.vulnerable_symbols),
        };
        // Absence only means something for a direct dependency.
        f.reachability = r.filter(|r| {
            r.status != ReachabilityStatus::NotImported || direct.contains(name.as_str())
        });
    }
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
}
