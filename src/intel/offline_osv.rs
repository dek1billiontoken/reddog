//! Offline OSV advisory database loader and version matcher.
//!
//! Reads advisories stored locally under `<intel_dir>/osv/` (`*.jsonl`, `*.json`)
//! plus an optional `query-index.json` written by `reddog intel sync`, and
//! matches `Package` inventories without any network access.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::osv::{Affected, Range, Vuln};
use crate::scanners::code::inventory::Package;

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct QueryIndex {
    /// Keyed by `query_key(ecosystem, name, version)`.
    #[serde(default)]
    pub entries: HashMap<String, Vec<String>>,
}

pub fn query_key(ecosystem: &str, name: &str, version: &str) -> String {
    format!(
        "{}\0{}\0{}",
        ecosystem.to_ascii_lowercase(),
        normalize_name(ecosystem, name),
        version.trim()
    )
}

pub fn normalize_name(ecosystem: &str, name: &str) -> String {
    let trimmed = name.trim();
    if ecosystem.eq_ignore_ascii_case("PyPI") {
        // PEP 503 canonicalization.
        let mut out = String::with_capacity(trimmed.len());
        let mut prev_dash = false;
        for ch in trimmed.chars() {
            if matches!(ch, '-' | '_' | '.') {
                if !prev_dash {
                    out.push('-');
                    prev_dash = true;
                }
            } else {
                out.push(ch.to_ascii_lowercase());
                prev_dash = false;
            }
        }
        out
    } else {
        trimmed.to_ascii_lowercase()
    }
}

pub struct OfflineOsvDb {
    pub vulns: HashMap<String, Vuln>,
    by_package: HashMap<(String, String), Vec<String>>,
    query_index: HashMap<String, Vec<String>>,
}

impl OfflineOsvDb {
    /// Loads local OSV advisories from `intel_dir`. Returns `Ok(None)` when no
    /// OSV files exist under `intel_dir/osv/` (or `intel_dir/osv-advisories.jsonl`).
    pub fn load(intel_dir: &Path) -> Result<Option<(Self, Vec<String>)>> {
        Self::load_with(intel_dir, true)
    }

    /// `include_bulk: false` skips whole-ecosystem exports (`osv-bulk/`),
    /// which `intel sync` keeps apart from the per-package advisories.
    pub fn load_with(intel_dir: &Path, include_bulk: bool) -> Result<Option<(Self, Vec<String>)>> {
        Self::load_filtered(intel_dir, include_bulk, None)
    }

    /// Loads only the whole-ecosystem exports that can hold advisories for
    /// `ecosystems`; a bundle with several distros would not fit in memory.
    pub fn load_for(intel_dir: &Path, ecosystems: &[&str]) -> Result<Option<(Self, Vec<String>)>> {
        Self::load_filtered(intel_dir, true, Some(ecosystems))
    }

    fn load_filtered(
        intel_dir: &Path,
        include_bulk: bool,
        ecosystems: Option<&[&str]>,
    ) -> Result<Option<(Self, Vec<String>)>> {
        let osv_dir = intel_dir.join("osv");
        let root_jsonl = intel_dir.join("osv-advisories.jsonl");
        let mut files = Vec::new();
        if osv_dir.is_dir() {
            collect_files(&osv_dir, &mut files)?;
        }
        let bulk_dir = intel_dir.join(super::bulk::BULK_DIR);
        if include_bulk && bulk_dir.is_dir() {
            let mut bulk = Vec::new();
            collect_files(&bulk_dir, &mut bulk)?;
            files.extend(
                bulk.into_iter()
                    .filter(|f| ecosystems.is_none_or(|e| super::bulk::file_may_cover(f, e))),
            );
        }
        if root_jsonl.is_file() {
            files.push(root_jsonl);
        }
        let index_path = osv_dir.join("query-index.json");
        let has_index = index_path.is_file();
        if files.is_empty() && !has_index {
            return Ok(None);
        }

        let mut db = OfflineOsvDb {
            vulns: HashMap::new(),
            by_package: HashMap::new(),
            query_index: HashMap::new(),
        };
        let mut warnings = Vec::new();

        if has_index {
            match std::fs::read(&index_path)
                .context("reading query-index.json")
                .and_then(|b| {
                    serde_json::from_slice::<QueryIndex>(&b).context("parsing query-index.json")
                }) {
                Ok(idx) => db.query_index = idx.entries,
                Err(e) => warnings.push(format!("offline OSV query-index ignored: {e:#}")),
            }
        }

        for path in files {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            match ext.as_str() {
                "jsonl" => load_jsonl(&path, &mut db, &mut warnings),
                "json" => load_json(&path, &mut db, &mut warnings),
                _ => {}
            }
        }

        if db.vulns.is_empty() && db.query_index.is_empty() {
            return Ok(None);
        }
        Ok(Some((db, warnings)))
    }

    fn insert_vuln(&mut self, v: Vuln) {
        let id = v.id.clone();
        for aff in &v.affected {
            if let Some(pkg) = &aff.package
                && !pkg.ecosystem.is_empty()
                && !pkg.name.is_empty()
            {
                let key = (
                    super::version::eco_key(&pkg.ecosystem),
                    normalize_name(&pkg.ecosystem, &pkg.name),
                );
                let list = self.by_package.entry(key).or_default();
                if !list.contains(&id) {
                    list.push(id.clone());
                }
            }
        }
        self.vulns.insert(id, v);
    }

    /// Advisory IDs affecting one (ecosystem, name, version).
    pub fn match_one(&self, ecosystem: &str, name: &str, version: &str) -> Vec<String> {
        let eco = crate::intel::osv::intern_ecosystem(ecosystem);
        let pkg = Package {
            ecosystem: eco,
            name: name.to_string(),
            version: version.to_string(),
            source: String::new(),
            license: None,
            purl_qualifiers: None,
        };
        self.match_packages(std::slice::from_ref(&pkg))
            .pop()
            .unwrap_or_default()
    }

    /// Matches every package against `query-index.json` and local `Vuln` affected rules.
    pub fn match_packages(&self, packages: &[Package]) -> Vec<Vec<String>> {
        packages
            .iter()
            .map(|pkg| {
                let mut matched = HashSet::new();
                let qk = query_key(pkg.ecosystem, &pkg.name, &pkg.version);
                if let Some(ids) = self.query_index.get(&qk) {
                    for id in ids {
                        if self.vulns.contains_key(id) {
                            matched.insert(id.clone());
                        }
                    }
                }
                let pkey = (
                    super::version::eco_key(pkg.ecosystem),
                    normalize_name(pkg.ecosystem, &pkg.name),
                );
                if let Some(candidates) = self.by_package.get(&pkey) {
                    for id in candidates {
                        if let Some(v) = self.vulns.get(id)
                            && vuln_affects(v, pkg)
                        {
                            matched.insert(id.clone());
                        }
                    }
                }
                let mut ids: Vec<String> = matched.into_iter().collect();
                ids.sort();
                ids
            })
            .collect()
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out)?;
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.eq_ignore_ascii_case("query-index.json")
                || name.eq_ignore_ascii_case("manifest.json")
            {
                continue;
            }
            if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("json" | "jsonl")
            ) {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn load_jsonl(path: &Path, db: &mut OfflineOsvDb, warnings: &mut Vec<String>) {
    let Ok(file) = File::open(path) else {
        warnings.push(format!("could not open {}", path.display()));
        return;
    };
    let reader = BufReader::new(file);
    let mut bad = 0usize;
    for line in reader.lines() {
        let Ok(line) = line else {
            bad += 1;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Vuln>(trimmed) {
            Ok(v) => db.insert_vuln(v),
            Err(_) => bad += 1,
        }
    }
    if bad > 0 {
        warnings.push(format!(
            "{}: skipped {bad} invalid OSV JSONL line(s)",
            path.display()
        ));
    }
}

fn load_json(path: &Path, db: &mut OfflineOsvDb, warnings: &mut Vec<String>) {
    let Ok(bytes) = std::fs::read(path) else {
        warnings.push(format!("could not read {}", path.display()));
        return;
    };
    if let Ok(v) = serde_json::from_slice::<Vuln>(&bytes) {
        db.insert_vuln(v);
        return;
    }
    if let Ok(list) = serde_json::from_slice::<Vec<Vuln>>(&bytes) {
        for v in list {
            db.insert_vuln(v);
        }
        return;
    }
    warnings.push(format!("{}: unrecognized OSV JSON format", path.display()));
}

fn vuln_affects(v: &Vuln, pkg: &Package) -> bool {
    let target_eco = super::version::eco_key(pkg.ecosystem);
    let target_name = normalize_name(pkg.ecosystem, &pkg.name);
    v.affected.iter().any(|aff| {
        let Some(p) = &aff.package else {
            return false;
        };
        if super::version::eco_key(&p.ecosystem) != target_eco
            || normalize_name(&p.ecosystem, &p.name) != target_name
        {
            return false;
        }
        affected_matches_version(aff, pkg.ecosystem, &pkg.version)
    })
}

fn affected_matches_version(aff: &Affected, eco: &str, version: &str) -> bool {
    if aff
        .versions
        .iter()
        .any(|v| v.trim().eq_ignore_ascii_case(version.trim()))
    {
        return true;
    }
    aff.ranges.iter().any(|r| range_matches(r, eco, version))
}

fn range_matches(range: &Range, eco: &str, version: &str) -> bool {
    let cmp_version = |a: &str, b: &str| super::version::compare(eco, a, b);
    let mut affected = false;
    for ev in &range.events {
        if let Some(intro) = ev.get("introduced").and_then(|v| v.as_str()) {
            if intro == "0" || cmp_version(version, intro) != Ordering::Less {
                affected = true;
            }
        } else if let Some(fixed) = ev.get("fixed").and_then(|v| v.as_str()) {
            if affected && cmp_version(version, fixed) != Ordering::Less {
                affected = false;
            }
        } else if let Some(last) = ev.get("last_affected").and_then(|v| v.as_str())
            && affected
            && cmp_version(version, last) == Ordering::Greater
        {
            affected = false;
        }
    }
    affected
}

/// Best-effort SemVer / ecosystem version comparator for offline OSV range checks.
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let (ca, pa) = split_version(a);
    let (cb, pb) = split_version(b);
    let max_len = ca.len().max(cb.len());
    for i in 0..max_len {
        let sa = ca.get(i).copied().unwrap_or("0");
        let sb = cb.get(i).copied().unwrap_or("0");
        let ord = cmp_segment(sa, sb);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(xa), Some(xb)) => {
            let parts_a: Vec<&str> = xa.split('.').collect();
            let parts_b: Vec<&str> = xb.split('.').collect();
            for (sa, sb) in parts_a.iter().zip(parts_b.iter()) {
                let ord = cmp_segment(sa, sb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            parts_a.len().cmp(&parts_b.len())
        }
    }
}

fn split_version(raw: &str) -> (Vec<&str>, Option<&str>) {
    let s = raw.trim();
    let s = s
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(s);
    let no_build = s.split('+').next().unwrap_or(s);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    (core.split('.').collect(), pre)
}

fn cmp_segment(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(eco: &'static str, name: &str, version: &str) -> Package {
        Package {
            ecosystem: eco,
            name: name.into(),
            version: version.into(),
            source: "lock".into(),
            license: None,
            purl_qualifiers: None,
        }
    }

    #[test]
    fn os_packages_match_with_distro_rules() {
        let mut db = OfflineOsvDb {
            vulns: HashMap::new(),
            by_package: HashMap::new(),
            query_index: HashMap::new(),
        };
        db.insert_vuln(serde_json::from_str(r#"{"id":"RHSA-1","affected":[{"package":{"name":"openssl-libs","ecosystem":"Red Hat:enterprise_linux:9::baseos"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-27.el9"}]}]}]}"#).unwrap());
        db.insert_vuln(serde_json::from_str(r#"{"id":"DSA-1","affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}]}"#).unwrap());
        let rh = "Red Hat:enterprise_linux:9";
        // Installed package knows only the major release; stream collapses.
        assert_eq!(
            db.match_one(rh, "openssl-libs", "1:3.0.7-24.el9"),
            vec!["RHSA-1"]
        );
        assert!(
            db.match_one(rh, "openssl-libs", "1:3.0.7-27.el9")
                .is_empty()
        );
        // Epoch 1 beats any epoch-0 version, which a SemVer compare misses.
        assert!(
            db.match_one(rh, "openssl-libs", "1:3.0.7-28.el9")
                .is_empty()
        );
        // `~deb12u1` sorts before the fixed `~deb12u2` and after `3.0.11-1~`.
        assert_eq!(
            db.match_one("Debian:12", "openssl", "3.0.11-1~deb12u1"),
            vec!["DSA-1"]
        );
        assert!(
            db.match_one("Debian:12", "openssl", "3.0.11-1~deb12u2")
                .is_empty()
        );
    }

    #[test]
    fn version_ordering_handles_semver_and_prerelease() {
        assert_eq!(cmp_version("4.17.20", "4.17.21"), Ordering::Less);
        assert_eq!(cmp_version("v1.2.10", "1.2.2"), Ordering::Greater);
        assert_eq!(cmp_version("1.2.3-alpha.1", "1.2.3"), Ordering::Less);
        assert_eq!(cmp_version("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(cmp_version("1.2.3+build1", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn matches_offline_osv_jsonl_and_query_index() {
        let dir = tempfile::tempdir().unwrap();
        let osv_dir = dir.path().join("osv");
        std::fs::create_dir_all(&osv_dir).unwrap();

        let vuln_range = r#"{"id":"GHSA-1111","summary":"Proto pollution","aliases":["CVE-2024-0001"],"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"#;
        let vuln_exact = r#"{"id":"PYSEC-2024-1","summary":"Py issue","aliases":["CVE-2024-0002"],"affected":[{"package":{"name":"my_pkg","ecosystem":"PyPI"},"versions":["1.0.0"]}]}"#;
        std::fs::write(
            osv_dir.join("advisories.jsonl"),
            format!("{vuln_range}\n{vuln_exact}\n"),
        )
        .unwrap();

        let (db, warnings) = OfflineOsvDb::load(dir.path()).unwrap().unwrap();
        assert!(warnings.is_empty());

        let pkgs = vec![
            pkg("npm", "lodash", "4.17.20"),
            pkg("npm", "lodash", "4.17.21"),
            pkg("PyPI", "My-Pkg", "1.0.0"),
        ];
        let hits = db.match_packages(&pkgs);
        assert_eq!(hits[0], vec!["GHSA-1111"]);
        assert!(hits[1].is_empty());
        assert_eq!(hits[2], vec!["PYSEC-2024-1"]);
    }
}
