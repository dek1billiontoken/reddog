//! Native dependency inventory from lockfiles. Lockfiles pin exact resolved
//! versions, which is what vulnerability matching and SBOMs need. A Maven or
//! Gradle manifest is read only when its directory has no lockfile, and only
//! for exactly pinned versions (see `manifest`); version ranges
//! (package.json, pom.xml ranges) are ignored rather than guessed.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{manifest, vendored, walk};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    /// OSV ecosystem name or PURL type for other components.
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    /// Evidence path relative to the scan root.
    pub source: String,
    /// License declared in the lockfile, when the format records it.
    pub license: Option<String>,
    pub purl_qualifiers: Option<String>,
}

impl Package {
    pub fn is_osv_supported(&self) -> bool {
        matches!(
            self.ecosystem,
            "crates.io"
                | "npm"
                | "PyPI"
                | "Go"
                | "Packagist"
                | "RubyGems"
                | "Maven"
                | "NuGet"
                | "Pub"
                | "Hex"
                | "SwiftURL"
                | "ConanCenter"
        ) || self.os_distro().is_some()
    }

    /// `(purl type, namespace, distro qualifier)` for OS packages from
    /// container images, whose OSV ecosystem is `<Distro>:<release>`.
    fn os_distro(&self) -> Option<(&'static str, &'static str, String)> {
        let (distro, release) = self
            .ecosystem
            .split_once(':')
            .unwrap_or((self.ecosystem, ""));
        // Release number without OSV suffixes (`24.04:LTS`, `enterprise_linux:9`).
        let num = release
            .split(':')
            .find(|p| p.starts_with(|c: char| c.is_ascii_digit() || c == 'v'))
            .unwrap_or("")
            .trim_start_matches('v');
        match distro {
            "Debian" => Some(("deb", "debian", format!("debian-{num}"))),
            "Ubuntu" => Some(("deb", "ubuntu", format!("ubuntu-{num}"))),
            "Alpine" => Some(("apk", "alpine", format!("alpine-{num}"))),
            "Wolfi" => Some(("apk", "wolfi", "wolfi".into())),
            "Chainguard" => Some(("apk", "chainguard", "chainguard".into())),
            "Red Hat" => Some(("rpm", "redhat", format!("rhel-{num}"))),
            "Rocky Linux" => Some(("rpm", "rocky-linux", format!("rocky-linux-{num}"))),
            "AlmaLinux" => Some(("rpm", "almalinux", format!("almalinux-{num}"))),
            _ => None,
        }
    }

    /// Package URL (https://github.com/package-url/purl-spec).
    pub fn purl(&self) -> String {
        if let Some((kind, ns, distro)) = self.os_distro() {
            // purl-spec puts an rpm epoch in a qualifier, not the version.
            let (epoch, version) = match self.version.split_once(':') {
                Some((e, v)) if kind == "rpm" && e.chars().all(|c| c.is_ascii_digit()) => {
                    (Some(e), v)
                }
                _ => (None, self.version.as_str()),
            };
            let mut q = Vec::new();
            if let Some(extra) = &self.purl_qualifiers {
                q.push(extra.clone());
            }
            if let Some(e) = epoch {
                q.push(format!("epoch={e}"));
            }
            q.push(format!("distro={distro}"));
            return format!("pkg:{kind}/{ns}/{}@{version}?{}", self.name, q.join("&"));
        }
        let (kind, ns_name) = match self.ecosystem {
            "crates.io" => ("cargo", self.name.clone()),
            "npm" => ("npm", self.name.replace('@', "%40")),
            "PyPI" => ("pypi", self.name.to_ascii_lowercase().replace('_', "-")),
            "Go" => ("golang", self.name.clone()),
            "Packagist" => ("composer", self.name.clone()),
            "RubyGems" => ("gem", self.name.clone()),
            "Maven" => ("maven", self.name.replacen(':', "/", 1)),
            "NuGet" => ("nuget", self.name.clone()),
            "Pub" => ("pub", self.name.clone()),
            "Hex" => ("hex", self.name.clone()),
            "SwiftURL" => ("swift", self.name.clone()),
            "ConanCenter" => ("conan", self.name.clone()),
            "github" => ("github", self.name.clone()),
            other => (other, self.name.clone()),
        };
        let mut purl = format!("pkg:{kind}/{ns_name}@{}", self.version);
        if let Some(qualifiers) = &self.purl_qualifiers {
            purl.push('?');
            purl.push_str(qualifiers);
        }
        purl
    }
}

pub(super) fn pkg(eco: &'static str, name: &str, version: &str, source: &str) -> Package {
    Package {
        ecosystem: eco,
        name: name.trim().to_string(),
        version: version.trim().to_string(),
        source: source.to_string(),
        license: None,
        purl_qualifiers: None,
    }
}

/// Lockfile parsers keyed by file name. Returns None for unsupported files.
pub(crate) fn parse_lockfile(file_name: &str, source: &str, text: &str) -> Option<Vec<Package>> {
    let lower = file_name.to_ascii_lowercase();
    Some(lockfile_kind(&lower)?(text, source))
}

type LockfileParser = fn(&str, &str) -> Vec<Package>;

fn lockfile_kind(lower: &str) -> Option<LockfileParser> {
    Some(match lower {
        "cargo.lock" => |text, source| toml_packages(text, "crates.io", source, true),
        "poetry.lock" | "uv.lock" => |text, source| toml_packages(text, "PyPI", source, false),
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock,
        "yarn.lock" => yarn_lock,
        "pnpm-lock.yaml" => pnpm_lock,
        "pipfile.lock" => pipfile_lock,
        "go.mod" => go_mod,
        "composer.lock" => composer_lock,
        "gemfile.lock" => gemfile_lock,
        "gradle.lockfile" => gradle_lock,
        "libs.versions.toml" => gradle_version_catalog,
        "packages.lock.json" => nuget_lock,
        "pubspec.lock" => pubspec_lock,
        "package.resolved" => swift_package_resolved,
        "mix.lock" => mix_lock,
        "conan.lock" => conan_lock,
        n if n.starts_with("requirements") && n.ends_with(".txt") => requirements,
        _ => return None,
    })
}

fn toml_packages(text: &str, eco: &'static str, source: &str, cargo: bool) -> Vec<Package> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    doc.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let t = p.as_table()?;
            // Cargo workspace members have no `source`; they are first-party code.
            if cargo && !t.contains_key("source") {
                return None;
            }
            if !cargo
                && t.get("source")
                    .and_then(|s| s.as_table())
                    .is_some_and(|s| s.contains_key("editable") || s.contains_key("virtual"))
            {
                return None;
            }
            Some(pkg(
                eco,
                t.get("name")?.as_str()?,
                t.get("version")?.as_str()?,
                source,
            ))
        })
        .collect()
}

fn npm_lock(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        // lockfileVersion 2/3: keys are install paths.
        for (path, meta) in packages {
            if path.is_empty() || meta.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = meta
                .get("name")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    path.rsplit_once("node_modules/")
                        .map(|(_, n)| n.to_string())
                });
            let (Some(name), Some(version)) = (name, meta.get("version").and_then(Value::as_str))
            else {
                continue;
            };
            let mut p = pkg("npm", &name, version, source);
            p.license = meta
                .get("license")
                .and_then(Value::as_str)
                .map(String::from);
            out.push(p);
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        // lockfileVersion 1: nested dependency tree.
        fn walk_v1(deps: &serde_json::Map<String, Value>, source: &str, out: &mut Vec<Package>) {
            for (name, meta) in deps {
                if let Some(v) = meta.get("version").and_then(Value::as_str)
                    && !v.starts_with("file:")
                {
                    out.push(pkg("npm", name, v, source));
                }
                if let Some(nested) = meta.get("dependencies").and_then(Value::as_object) {
                    walk_v1(nested, source, out);
                }
            }
        }
        walk_v1(deps, source, &mut out);
    }
    out
}

/// `@scope/name@^1.0` / `name@npm:^1.0` → `@scope/name` / `name`.
fn npm_spec_name(spec: &str) -> Option<&str> {
    let spec = spec.trim().trim_matches('"');
    let at = spec[1..].find('@')? + 1;
    Some(&spec[..at])
}

fn yarn_lock(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && line.ends_with(':') {
            let first = line.trim_end_matches(':').split(',').next().unwrap_or("");
            current = npm_spec_name(first)
                .filter(|n| !n.starts_with("__metadata"))
                .map(String::from);
            continue;
        }
        let t = line.trim();
        // v1: `version "1.2.3"`; berry: `version: 1.2.3`
        let version = t
            .strip_prefix("version ")
            .or_else(|| t.strip_prefix("version: "))
            .map(|v| v.trim().trim_matches('"'));
        if let (Some(name), Some(v)) = (current.take(), version) {
            if !v.contains("0.0.0-use.local") {
                out.push(pkg("npm", &name, v, source));
            }
        } else if version.is_none()
            && let Some(name) = current.take()
        {
            current = Some(name);
        }
    }
    out
}

fn pnpm_lock(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
        // v6: `/name@1.2.3` or `/@scope/name@1.2.3(peer@x)`; v9: `name@1.2.3`
        let key = key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        if let Some(name) = npm_spec_name(key) {
            let version = &key[name.len() + 1..];
            if !version.is_empty() {
                out.push(pkg("npm", name, version, source));
            }
        }
    }
    out
}

fn requirements(text: &str, source: &str) -> Vec<Package> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty() && !l.starts_with('-'))
        .filter_map(|l| {
            let l = l.split(';').next()?.trim();
            let (name, version) = l.split_once("==")?;
            let name = name.split('[').next()?.trim();
            let version = version.split([',', ' ']).next()?.trim();
            (!name.is_empty() && !version.is_empty()).then(|| pkg("PyPI", name, version, source))
        })
        .collect()
}

fn pipfile_lock(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    ["default", "develop"]
        .iter()
        .filter_map(|k| doc.get(*k).and_then(Value::as_object))
        .flatten()
        .filter_map(|(name, meta)| {
            let v = meta.get("version")?.as_str()?.trim_start_matches("==");
            Some(pkg("PyPI", name, v, source))
        })
        .collect()
}

fn go_mod(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.starts_with("require (") {
            in_block = true;
            continue;
        }
        if in_block && t == ")" {
            in_block = false;
            continue;
        }
        let spec = if in_block {
            t
        } else if let Some(rest) = t.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let mut parts = spec.split_whitespace();
        if let (Some(m), Some(v)) = (parts.next(), parts.next()) {
            out.push(pkg("Go", m, v, source));
        }
    }
    out
}

fn composer_lock(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    ["packages", "packages-dev"]
        .iter()
        .filter_map(|k| doc.get(*k).and_then(Value::as_array))
        .flatten()
        .filter_map(|p| {
            let mut out = pkg(
                "Packagist",
                p.get("name")?.as_str()?,
                p.get("version")?.as_str()?.trim_start_matches('v'),
                source,
            );
            out.license = p
                .get("license")
                .and_then(Value::as_array)
                .and_then(|l| l.first())
                .and_then(Value::as_str)
                .map(String::from);
            Some(out)
        })
        .collect()
}

fn gemfile_lock(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        // Exactly four spaces: a resolved gem; deeper lines are its requirements.
        if in_specs && line.starts_with("    ") && !line.starts_with("     ") {
            let t = line.trim();
            if let Some((name, rest)) = t.split_once(" (") {
                let version = rest.trim_end_matches(')').split('-').next().unwrap_or("");
                out.push(pkg("RubyGems", name, version, source));
            }
        }
    }
    out
}

fn gradle_lock(text: &str, source: &str) -> Vec<Package> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("empty="))
        .filter_map(|l| {
            let coords = l.split('=').next()?;
            let mut parts = coords.split(':');
            let (g, a, v) = (parts.next()?, parts.next()?, parts.next()?);
            Some(pkg("Maven", &format!("{g}:{a}"), v, source))
        })
        .collect()
}

fn nuget_lock(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    doc.get("dependencies")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|frameworks| frameworks.values())
        .filter_map(Value::as_object)
        .flatten()
        .filter_map(|(name, meta)| {
            if meta.get("type").and_then(Value::as_str) == Some("Project") {
                return None;
            }
            Some(pkg("NuGet", name, meta.get("resolved")?.as_str()?, source))
        })
        .collect()
}

pub struct Inventory {
    pub packages: Vec<Package>,
    pub lockfiles: Vec<String>,
}

/// Collects packages from supported lockfiles and source evidence under the roots.
pub fn collect(roots: &[PathBuf], include_ignored: bool) -> Inventory {
    let mut set = BTreeSet::new();
    let mut lockfiles = Vec::new();
    let mut lock_dirs: HashSet<PathBuf> = HashSet::new();
    let mut manifests: Vec<(PathBuf, String, manifest::ManifestParser)> = Vec::new();
    for root in roots {
        for path in walk::inventory_files(root, include_ignored) {
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if let Some(parse) = manifest::manifest_kind(&lower) {
                manifests.push((path.clone(), walk::display(root, &path), parse));
                continue;
            }
            let source_kind = vendored::supports(&path, &name);
            let lockfile = lockfile_kind(&lower);
            if !source_kind && lockfile.is_none() {
                continue;
            }
            let rel = walk::display(root, &path);
            let Some(text) = walk::read_text(&path) else {
                continue;
            };
            if let Some(parse) = lockfile {
                set.extend(
                    parse(&text, &rel)
                        .into_iter()
                        .filter(|p| !p.version.is_empty()),
                );
                lock_dirs.insert(path.parent().map(Path::to_path_buf).unwrap_or_default());
                lockfiles.push(rel);
            } else {
                set.extend(vendored::parse_file(&path, &name, &rel, &text));
            }
        }
    }
    // A lockfile in the same directory is authoritative over the manifest.
    for (path, rel, parse) in manifests {
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if lock_dirs.contains(&dir) {
            continue;
        }
        let Some(text) = walk::read_text(&path) else {
            continue;
        };
        let found = parse(&text, &rel);
        if !found.is_empty() {
            set.extend(found);
            lockfiles.push(rel);
        }
    }
    Inventory {
        packages: set.into_iter().collect(),
        lockfiles,
    }
}

/// Gradle version catalog (`libs.versions.toml`): exact Maven coordinates only.
fn gradle_version_catalog(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let versions: std::collections::HashMap<&str, &str> = doc
        .get("versions")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let s = v
                .as_str()
                .or_else(|| v.as_table()?.get("strictly").and_then(toml::Value::as_str))
                .or_else(|| v.as_table()?.get("require").and_then(toml::Value::as_str))?;
            Some((k.as_str(), s.trim()))
        })
        .collect();

    let Some(libs) = doc.get("libraries").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in libs.values() {
        let (coord, ver_raw) = if let Some(s) = entry.as_str() {
            let mut parts = s.split(':');
            let (Some(g), Some(a), Some(v)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            (format!("{g}:{a}"), v.trim().to_string())
        } else if let Some(t) = entry.as_table() {
            let coord = if let Some(m) = t.get("module").and_then(toml::Value::as_str) {
                m.trim().to_string()
            } else if let (Some(g), Some(n)) = (
                t.get("group").and_then(toml::Value::as_str),
                t.get("name").and_then(toml::Value::as_str),
            ) {
                format!("{}:{}", g.trim(), n.trim())
            } else {
                continue;
            };
            let ver = if let Some(v) = t.get("version").and_then(toml::Value::as_str) {
                v.trim().to_string()
            } else if let Some(vt) = t.get("version").and_then(toml::Value::as_table) {
                if let Some(r) = vt.get("ref").and_then(toml::Value::as_str) {
                    let Some(resolved) = versions.get(r) else {
                        continue;
                    };
                    (*resolved).to_string()
                } else if let Some(s) = vt
                    .get("strictly")
                    .or_else(|| vt.get("require"))
                    .and_then(toml::Value::as_str)
                {
                    s.trim().to_string()
                } else {
                    continue;
                }
            } else {
                continue;
            };
            (coord, ver)
        } else {
            continue;
        };
        if !coord.contains(':')
            || ver_raw.is_empty()
            || ver_raw.contains(['[', ']', '(', ')', ',', '+', '$', ' '])
            || ver_raw.ends_with("-SNAPSHOT")
        {
            continue;
        }
        out.push(pkg("Maven", &coord, &ver_raw, source));
    }
    out
}

/// Dart / Flutter `pubspec.lock` (YAML): extracts hosted packages with exact versions.
fn pubspec_lock(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_packages = false;
    let mut current: Option<String> = None;
    let mut is_hosted = false;
    let mut version: Option<String> = None;

    let flush = |out: &mut Vec<Package>,
                 current: &mut Option<String>,
                 is_hosted: &mut bool,
                 version: &mut Option<String>| {
        if let (Some(name), Some(ver)) = (current.take(), version.take())
            && *is_hosted
            && !ver.is_empty()
        {
            out.push(pkg("Pub", &name, &ver, source));
        }
        *is_hosted = false;
    };

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent == 0 {
            flush(&mut out, &mut current, &mut is_hosted, &mut version);
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if indent == 2 && trimmed.ends_with(':') {
            flush(&mut out, &mut current, &mut is_hosted, &mut version);
            let name = trimmed
                .trim_end_matches(':')
                .trim_matches('"')
                .trim_matches('\'');
            if !name.is_empty() {
                current = Some(name.to_string());
            }
        } else if indent >= 4 && current.is_some() {
            if let Some(rest) = trimmed.strip_prefix("source:") {
                let s = rest.trim().trim_matches('"').trim_matches('\'');
                is_hosted = s == "hosted";
            } else if let Some(rest) = trimmed.strip_prefix("version:") {
                let v = rest.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    version = Some(v.to_string());
                }
            }
        }
    }
    flush(&mut out, &mut current, &mut is_hosted, &mut version);
    out
}

/// Swift Package Manager `Package.resolved` (v1, v2, and v3 JSON).
fn swift_package_resolved(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let pins = doc.get("pins").and_then(Value::as_array).or_else(|| {
        doc.get("object")
            .and_then(|o| o.get("pins"))
            .and_then(Value::as_array)
    });
    let Some(pins) = pins else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pin in pins {
        let Some(ver) = pin
            .get("state")
            .and_then(|s| s.get("version"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        let raw_loc = pin
            .get("location")
            .or_else(|| pin.get("repositoryURL"))
            .and_then(Value::as_str)
            .or_else(|| pin.get("identity").and_then(Value::as_str));
        let Some(loc) = raw_loc else {
            continue;
        };
        let norm = loc
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .trim_end_matches(".git");
        if !norm.is_empty() {
            out.push(pkg("SwiftURL", norm, ver, source));
        }
    }
    out
}

/// Elixir `mix.lock` (`"name": {:hex, :pkg, "1.2.3", ...}`).
fn mix_lock(text: &str, source: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((_, inner)) = line.split_once("{:hex,") else {
            continue;
        };
        let mut parts = inner.splitn(4, ',').map(str::trim);
        let Some(pkg_atom) = parts.next() else {
            continue;
        };
        let Some(ver_raw) = parts.next() else {
            continue;
        };
        let name = pkg_atom.trim_start_matches(':').trim_matches('"');
        let ver = ver_raw.trim_matches('"');
        if !name.is_empty() && !ver.is_empty() {
            out.push(pkg("Hex", name, ver, source));
        }
    }
    out
}

/// Conan v2 `conan.lock` (JSON `requires` / `build_requires` / `python_requires`).
fn conan_lock(text: &str, source: &str) -> Vec<Package> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for key in ["requires", "build_requires", "python_requires"] {
        let Some(arr) = doc.get(key).and_then(Value::as_array) else {
            continue;
        };
        for item in arr {
            let Some(raw) = item.as_str() else {
                continue;
            };
            // Format: `name/version[#rrev][@user/channel][%timestamp]`
            let base = raw.split(['#', '@', '%']).next().unwrap_or("");
            let Some((name, ver)) = base.split_once('/') else {
                continue;
            };
            if !name.is_empty() && !ver.is_empty() {
                out.push(pkg("ConanCenter", name, ver, source));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(p: &[Package]) -> Vec<String> {
        p.iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect()
    }

    #[test]
    fn cargo_lock_skips_workspace_members() {
        let t = r#"
[[package]]
name = "reddog"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        assert_eq!(
            names(&parse_lockfile("Cargo.lock", "Cargo.lock", t).unwrap()),
            vec!["serde@1.0.229"]
        );
    }

    #[test]
    fn npm_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.20","license":"MIT"},
            "node_modules/a/node_modules/@scope/b":{"version":"2.0.0"},
            "packages/local":{"link":true}}}"#;
        // serde_json maps are key-ordered, so "node_modules/a/..." sorts first.
        let p = parse_lockfile("package-lock.json", "x", v3).unwrap();
        assert_eq!(names(&p), vec!["@scope/b@2.0.0", "lodash@4.17.20"]);
        assert_eq!(p[1].license.as_deref(), Some("MIT"));
        assert_eq!(p[0].purl(), "pkg:npm/%40scope/b@2.0.0");

        let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0",
            "dependencies":{"b":{"version":"2.0.0"}}},"c":{"version":"file:../c"}}}"#;
        assert_eq!(
            names(&parse_lockfile("package-lock.json", "x", v1).unwrap()),
            vec!["a@1.0.0", "b@2.0.0"]
        );
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn lockfile v1\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.13\"\n  resolved \"https://x\"\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n";
        assert_eq!(
            names(&parse_lockfile("yarn.lock", "x", v1).unwrap()),
            vec!["@babel/code-frame@7.12.13", "lodash@4.17.21"]
        );
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
        assert_eq!(
            names(&parse_lockfile("yarn.lock", "x", berry).unwrap()),
            vec!["lodash@4.17.21"]
        );
    }

    #[test]
    fn pnpm_v6_and_v9() {
        let t = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n\npackages:\n  /lodash@4.17.21:\n    resolution: {integrity: x}\n  '@scope/pkg@1.2.3(react@18.2.0)':\n    resolution: {integrity: y}\n  react@18.2.0:\n    resolution: {integrity: z}\n\nsnapshots:\n  lodash@4.17.21: {}\n";
        assert_eq!(
            names(&parse_lockfile("pnpm-lock.yaml", "x", t).unwrap()),
            vec!["lodash@4.17.21", "@scope/pkg@1.2.3", "react@18.2.0"]
        );
    }

    #[test]
    fn python_formats() {
        let req = "# deps\nDjango==3.2.0\nrequests[socks]==2.25.1 ; python_version > '3'\nflask>=2\n-r other.txt\n";
        assert_eq!(
            names(&parse_lockfile("requirements-dev.txt", "x", req).unwrap()),
            vec!["Django@3.2.0", "requests@2.25.1"]
        );
        let poetry = "[[package]]\nname = \"django\"\nversion = \"3.2.0\"\n";
        assert_eq!(
            names(&parse_lockfile("poetry.lock", "x", poetry).unwrap()),
            vec!["django@3.2.0"]
        );
        let pipfile = r#"{"default":{"django":{"version":"==3.2.0"}},"develop":{"pytest":{"version":"==7.0.0"}}}"#;
        assert_eq!(
            names(&parse_lockfile("Pipfile.lock", "x", pipfile).unwrap()),
            vec!["django@3.2.0", "pytest@7.0.0"]
        );
    }

    #[test]
    fn go_composer_gem_gradle_nuget() {
        let gomod = "module x\n\ngo 1.22\n\nrequire golang.org/x/net v0.17.0\n\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\tgithub.com/c/d v0.1.0\n)\n";
        assert_eq!(
            names(&parse_lockfile("go.mod", "x", gomod).unwrap()),
            vec![
                "golang.org/x/net@v0.17.0",
                "github.com/a/b@v1.2.3",
                "github.com/c/d@v0.1.0"
            ]
        );
        let composer = r#"{"packages":[{"name":"monolog/monolog","version":"v2.9.1","license":["MIT"]}],"packages-dev":[]}"#;
        let c = parse_lockfile("composer.lock", "x", composer).unwrap();
        assert_eq!(names(&c), vec!["monolog/monolog@2.9.1"]);
        assert_eq!(c[0].license.as_deref(), Some("MIT"));
        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n      actionpack (= 7.0.4)\n    nokogiri (1.14.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(
            names(&parse_lockfile("Gemfile.lock", "x", gem).unwrap()),
            vec!["rails@7.0.4", "nokogiri@1.14.0"]
        );
        let gradle =
            "# comment\norg.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\nempty=\n";
        let g = parse_lockfile("gradle.lockfile", "x", gradle).unwrap();
        assert_eq!(
            names(&g),
            vec!["org.apache.logging.log4j:log4j-core@2.14.1"]
        );
        assert_eq!(
            g[0].purl(),
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );
        let nuget = r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"},"MyLib":{"type":"Project"}}}}"#;
        assert_eq!(
            names(&parse_lockfile("packages.lock.json", "x", nuget).unwrap()),
            vec!["Newtonsoft.Json@12.0.1"]
        );
    }

    #[test]
    fn manifest_used_only_without_sibling_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let pom = r#"<project><dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>"#;
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::create_dir_all(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("a/pom.xml"), pom).unwrap();
        std::fs::write(dir.path().join("b/pom.xml"), pom).unwrap();
        std::fs::write(
            dir.path().join("b/gradle.lockfile"),
            "org.yaml:snakeyaml:2.2=runtimeClasspath\n",
        )
        .unwrap();
        let inv = collect(&[dir.path().to_path_buf()], false);
        let got: Vec<(String, String)> = inv
            .packages
            .iter()
            .map(|p| (p.version.clone(), p.source.replace('\\', "/")))
            .collect();
        assert_eq!(
            got,
            vec![
                ("1.33".to_string(), "a/pom.xml".to_string()),
                ("2.2".to_string(), "b/gradle.lockfile".to_string()),
            ]
        );
    }

    #[test]
    fn unsupported_files_are_ignored() {
        assert!(parse_lockfile("package.json", "x", "{}").is_none());
    }

    #[test]
    fn parses_gradle_version_catalog() {
        let toml = r#"
[versions]
jackson = "2.17.1"
spring = { strictly = "6.1.8" }

[libraries]
jackson-databind = { group = "com.fasterxml.jackson.core", name = "jackson-databind", version.ref = "jackson" }
spring-web = { module = "org.springframework:spring-web", version.ref = "spring" }
guava = "com.google.guava:guava:33.2.0-jre"
snap = "com.example:dev:1.0.0-SNAPSHOT"
"#;
        let pkgs = gradle_version_catalog(toml, "gradle/libs.versions.toml");
        assert_eq!(pkgs.len(), 3);
        assert!(
            pkgs.iter()
                .any(|p| p.name == "com.fasterxml.jackson.core:jackson-databind"
                    && p.version == "2.17.1")
        );
        assert!(
            pkgs.iter()
                .any(|p| p.name == "org.springframework:spring-web" && p.version == "6.1.8")
        );
        assert!(
            pkgs.iter()
                .any(|p| p.name == "com.google.guava:guava" && p.version == "33.2.0-jre")
        );
    }

    #[test]
    fn parses_pubspec_swift_mix_and_conan_locks() {
        let pub_yaml = r#"
packages:
  http:
    dependency: "direct main"
    source: hosted
    version: "1.2.1"
  local_pkg:
    source: path
    version: "0.0.1"
"#;
        let pub_pkgs = pubspec_lock(pub_yaml, "pubspec.lock");
        assert_eq!(pub_pkgs.len(), 1);
        assert_eq!(pub_pkgs[0].ecosystem, "Pub");
        assert_eq!(pub_pkgs[0].name, "http");
        assert_eq!(pub_pkgs[0].version, "1.2.1");
        assert!(pub_pkgs[0].is_osv_supported());
        assert_eq!(pub_pkgs[0].purl(), "pkg:pub/http@1.2.1");

        let swift_json = r#"{"pins":[{"identity":"swift-nio","location":"https://github.com/apple/swift-nio.git","state":{"version":"2.65.0"}}],"version":2}"#;
        let swift_pkgs = swift_package_resolved(swift_json, "Package.resolved");
        assert_eq!(swift_pkgs.len(), 1);
        assert_eq!(swift_pkgs[0].ecosystem, "SwiftURL");
        assert_eq!(swift_pkgs[0].name, "github.com/apple/swift-nio");
        assert_eq!(swift_pkgs[0].version, "2.65.0");
        assert!(swift_pkgs[0].is_osv_supported());

        let mix = r#"%{
  "phoenix": {:hex, :phoenix, "1.7.12", "abc123", [:mix], [], "hexpm", "def456"},
  "plug": {:hex, :plug, "1.15.3", "xyz", [:mix], [], "hexpm", "uvw"},
}"#;
        let mix_pkgs = mix_lock(mix, "mix.lock");
        assert_eq!(mix_pkgs.len(), 2);
        assert_eq!(mix_pkgs[0].ecosystem, "Hex");
        assert_eq!(mix_pkgs[0].name, "phoenix");
        assert_eq!(mix_pkgs[0].version, "1.7.12");

        let conan =
            r#"{"version":"0.5","requires":["openssl/3.2.1#abc123%1700000000","zlib/1.3.1"]}"#;
        let conan_pkgs = conan_lock(conan, "conan.lock");
        assert_eq!(conan_pkgs.len(), 2);
        assert_eq!(conan_pkgs[0].ecosystem, "ConanCenter");
        assert_eq!(conan_pkgs[0].name, "openssl");
        assert_eq!(conan_pkgs[0].version, "3.2.1");
    }
}
