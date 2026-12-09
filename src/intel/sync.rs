//! Offline vulnerability intelligence synchronization (`reddog intel sync`)
//! and bundle inspection (`reddog intel status`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::exploit::{self, EpssResponse, EpssRow};
use super::http::HttpClient;
use super::offline_osv::{OfflineOsvDb, QueryIndex, query_key};
use super::osv::{OsvClient, Query, Vuln};
use crate::report;
use crate::scanners::code::inventory::{self, Package};

#[derive(Debug, Clone)]
pub struct SyncRequest {
    pub out_dir: PathBuf,
    pub paths: Vec<PathBuf>,
    pub sboms: Vec<PathBuf>,
    pub reports: Vec<PathBuf>,
    pub osv_url: String,
    pub kev_url: String,
    pub epss_url: String,
    pub skip_kev: bool,
    pub skip_epss: bool,
    pub skip_osv: bool,
    /// Whole-ecosystem OSV exports to download (`Alpine`, `Ubuntu:24.04:LTS`).
    pub osv_bulk: Vec<String>,
    pub osv_bulk_url: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IntelManifest {
    pub synced_at: String,
    pub kev_entries: usize,
    pub epss_entries: usize,
    pub osv_advisories: usize,
    pub osv_queries: usize,
    #[serde(default)]
    pub osv_bulk: Vec<super::bulk::BulkEntry>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct IntelStatus {
    pub intel_dir: String,
    pub manifest: Option<IntelManifest>,
    pub kev_present: bool,
    pub kev_entries: usize,
    pub epss_present: bool,
    pub epss_entries: usize,
    pub osv_present: bool,
    pub osv_advisories: usize,
}

pub fn status(intel_dir: &Path) -> Result<IntelStatus> {
    let manifest = std::fs::read(intel_dir.join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<IntelManifest>(&b).ok());
    let kev = exploit::load_local_kev(intel_dir);
    let epss = exploit::load_local_epss(intel_dir, None);
    // Bulk exports are counted by line, not loaded: they can be gigabytes.
    let osv = OfflineOsvDb::load_with(intel_dir, false)?;
    let bulk_lines: usize = std::fs::read_dir(intel_dir.join(super::bulk::BULK_DIR))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "jsonl"))
        .filter_map(|e| std::fs::File::open(e.path()).ok())
        .map(|f| {
            use std::io::BufRead;
            std::io::BufReader::new(f).lines().count()
        })
        .sum();
    let osv_advisories = osv.as_ref().map(|(db, _)| db.vulns.len()).unwrap_or(0) + bulk_lines;
    Ok(IntelStatus {
        intel_dir: intel_dir.display().to_string(),
        manifest,
        kev_present: kev.is_some(),
        kev_entries: kev.as_ref().map_or(0, HashMap::len),
        epss_present: !epss.is_empty()
            || intel_dir.join("epss.json").is_file()
            || intel_dir.join("epss.csv").is_file(),
        epss_entries: epss.len(),
        osv_present: osv.is_some() || bulk_lines > 0,
        osv_advisories,
    })
}

pub async fn sync(req: SyncRequest) -> Result<IntelManifest> {
    super::http::Url::parse(&req.osv_url).context("osv_url")?;
    super::http::Url::parse(&req.kev_url).context("kev_url")?;
    super::http::Url::parse(&req.epss_url).context("epss_url")?;

    std::fs::create_dir_all(&req.out_dir)
        .with_context(|| format!("creating {}", req.out_dir.display()))?;
    let http = HttpClient::new(Duration::from_secs(60))?;
    let mut warnings = Vec::new();
    let mut cves: HashSet<String> = HashSet::new();

    // 1. CISA KEV
    let mut kev_entries = 0usize;
    // A blocked or failing feed is a warning: the other sources still sync
    // and the previous copy, if any, stays in use.
    let fetched_kev = if req.skip_kev {
        None
    } else {
        let r = async {
            let resp = http.get(&req.kev_url).await?.ok()?;
            let parsed = exploit::parse_kev(&resp.body)?;
            std::fs::write(req.out_dir.join("kev.json"), &resp.body).context("writing kev.json")?;
            anyhow::Ok(parsed)
        }
        .await;
        match r {
            Ok(parsed) => Some(parsed),
            Err(e) => {
                warnings.push(format!("KEV feed not synced: {e:#}"));
                None
            }
        }
    };
    if let Some(parsed) = fetched_kev.or_else(|| exploit::load_local_kev(&req.out_dir)) {
        kev_entries = parsed.len();
        cves.extend(parsed.keys().cloned());
    }

    // 2. OSV advisories from lockfiles (`--path`) and SBOMs (`--sbom`)
    let mut packages = Vec::new();
    if !req.paths.is_empty() {
        let inv = inventory::collect(&req.paths, false);
        packages.extend(inv.packages);
    }
    for sbom_path in &req.sboms {
        packages.extend(packages_from_sbom(sbom_path)?);
    }

    packages.retain(Package::is_osv_supported);
    let mut osv_advisories = 0usize;
    let mut osv_queries = 0usize;
    if !req.skip_osv && !packages.is_empty() {
        let osv_dir = req.out_dir.join("osv");
        std::fs::create_dir_all(&osv_dir)?;

        // Merge with existing local advisories/index so repeated syncs accumulate cleanly.
        let mut vulns_by_id: BTreeMap<String, Vuln> = BTreeMap::new();
        let mut query_entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some((existing_db, existing_warnings)) =
            OfflineOsvDb::load_with(&req.out_dir, false)?
        {
            warnings.extend(existing_warnings);
            for (id, v) in existing_db.vulns {
                vulns_by_id.insert(id, v);
            }
        }
        let idx_path = osv_dir.join("query-index.json");
        if idx_path.is_file()
            && let Ok(bytes) = std::fs::read(&idx_path)
            && let Ok(idx) = serde_json::from_slice::<QueryIndex>(&bytes)
        {
            for (k, v) in idx.entries {
                query_entries.insert(k, v);
            }
        }

        let client = OsvClient::new(&http, &req.osv_url);
        let queries: Vec<Query<'_>> = packages
            .iter()
            .map(|p| Query {
                ecosystem: p.ecosystem,
                name: &p.name,
                version: &p.version,
            })
            .collect();
        let ids_per_pkg = client.query_batch(&queries).await?;
        let mut to_fetch = HashSet::new();
        for (pkg, ids) in packages.iter().zip(&ids_per_pkg) {
            let key = query_key(pkg.ecosystem, &pkg.name, &pkg.version);
            query_entries.insert(key, ids.clone());
            for id in ids {
                if !vulns_by_id.contains_key(id) {
                    to_fetch.insert(id.clone());
                }
            }
        }
        let (fetched, errs) = client.fetch_all(to_fetch).await;
        warnings.extend(errs);
        for (id, v) in fetched {
            vulns_by_id.insert(id, v);
        }

        for v in vulns_by_id.values() {
            if v.id.starts_with("CVE-") {
                cves.insert(v.id.to_ascii_uppercase());
            }
            for a in &v.aliases {
                if a.starts_with("CVE-") {
                    cves.insert(a.to_ascii_uppercase());
                }
            }
        }

        let mut jsonl = String::new();
        for v in vulns_by_id.values() {
            jsonl.push_str(&serde_json::to_string(v)?);
            jsonl.push('\n');
        }
        std::fs::write(osv_dir.join("advisories.jsonl"), jsonl)
            .context("writing osv/advisories.jsonl")?;

        let idx = QueryIndex {
            entries: query_entries.into_iter().collect(),
        };
        osv_queries = idx.entries.len();
        osv_advisories = vulns_by_id.len();
        std::fs::write(&idx_path, serde_json::to_vec_pretty(&idx)?)
            .context("writing osv/query-index.json")?;
    } else if let Some((existing_db, _)) = OfflineOsvDb::load(&req.out_dir)? {
        osv_advisories = existing_db.vulns.len();
        for v in existing_db.vulns.values() {
            if v.id.starts_with("CVE-") {
                cves.insert(v.id.to_ascii_uppercase());
            }
            for a in &v.aliases {
                if a.starts_with("CVE-") {
                    cves.insert(a.to_ascii_uppercase());
                }
            }
        }
    }

    // 2b. Whole-ecosystem exports
    let mut osv_bulk = Vec::new();
    if !req.osv_bulk.is_empty() {
        super::http::Url::parse(&req.osv_bulk_url).context("osv_bulk_url")?;
        let bulk_http = HttpClient::new(Duration::from_secs(1800))?;
        for spec in &req.osv_bulk {
            let entry = super::bulk::sync_one(&bulk_http, &req.osv_bulk_url, spec, &req.out_dir)
                .await
                .with_context(|| format!("OSV export {spec}"))?;
            if entry.advisories == 0 {
                warnings.push(format!(
                    "OSV export {spec}: no advisories matched; check the ecosystem name"
                ));
            }
            osv_bulk.push(entry);
        }
    }

    // 3. Collect CVEs from any saved reports passed via `--report`
    for rep_path in &req.reports {
        let rep = report::load(rep_path)?;
        for f in &rep.findings {
            for cve in &f.cve {
                cves.insert(cve.to_ascii_uppercase());
            }
        }
    }

    // 4. FIRST EPSS for all known CVEs (KEV + OSV + reports)
    let mut epss_map = exploit::load_local_epss(&req.out_dir, None);
    if !req.skip_epss && !cves.is_empty() {
        let mut cve_list: Vec<String> = cves.into_iter().collect();
        cve_list.sort();
        let (fetched, err) = exploit::fetch_epss(&http, &req.epss_url, &cve_list).await;
        if let Some(e) = err {
            warnings.push(e);
        }
        epss_map.extend(fetched);
        let mut rows: Vec<EpssRow> = epss_map
            .iter()
            .map(|(cve, (epss, pct))| EpssRow {
                cve: cve.clone(),
                epss: format!("{epss:.6}"),
                percentile: format!("{pct:.6}"),
            })
            .collect();
        rows.sort_by(|a, b| a.cve.cmp(&b.cve));
        let payload = EpssResponse { data: rows };
        std::fs::write(
            req.out_dir.join("epss.json"),
            serde_json::to_vec_pretty(&payload)?,
        )
        .context("writing epss.json")?;
    }

    let manifest = IntelManifest {
        synced_at: Utc::now().to_rfc3339(),
        kev_entries,
        epss_entries: epss_map.len(),
        osv_advisories,
        osv_queries,
        osv_bulk,
        warnings,
    };
    std::fs::write(
        req.out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )
    .context("writing manifest.json")?;
    Ok(manifest)
}

fn cdx_license(component: &Value) -> Option<String> {
    let items = component.get("licenses")?.as_array()?;
    let mut labels = Vec::new();
    for item in items {
        let raw = item
            .get("expression")
            .and_then(Value::as_str)
            .or_else(|| {
                item.get("license")
                    .and_then(|l| l.get("id"))
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                item.get("license")
                    .and_then(|l| l.get("name"))
                    .and_then(Value::as_str)
            });
        if let Some(s) = raw.map(str::trim)
            && !s.is_empty()
            && !matches!(s, "NOASSERTION" | "NONE")
        {
            labels.push(s.to_string());
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(" AND "))
    }
}

fn spdx_license(pkg: &Value) -> Option<String> {
    for key in ["licenseConcluded", "licenseDeclared"] {
        if let Some(s) = pkg.get(key).and_then(Value::as_str).map(str::trim)
            && !s.is_empty()
            && !matches!(s, "NOASSERTION" | "NONE")
        {
            return Some(s.to_string());
        }
    }
    None
}

fn walk_cdx_components(components: &[Value], source: &str, out: &mut Vec<Package>) {
    for c in components {
        if let Some(purl) = c.get("purl").and_then(Value::as_str)
            && let Some(mut pkg) = parse_purl(purl, source)
        {
            pkg.license = cdx_license(c);
            out.push(pkg);
        }
        if let Some(children) = c.get("components").and_then(Value::as_array) {
            walk_cdx_components(children, source, out);
        }
    }
}

/// Extracts `Package` items from CycloneDX or SPDX JSON SBOMs via `purl` references.
pub fn packages_from_sbom(path: &Path) -> Result<Vec<Package>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading SBOM {}", path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing SBOM JSON {}", path.display()))?;
    let source = path.display().to_string();
    let mut out = Vec::new();

    if let Some(components) = doc.get("components").and_then(Value::as_array) {
        walk_cdx_components(components, &source, &mut out);
    }
    if let Some(packages) = doc.get("packages").and_then(Value::as_array) {
        for p in packages {
            let lic = spdx_license(p);
            if let Some(refs) = p.get("externalRefs").and_then(Value::as_array) {
                for r in refs {
                    if r.get("referenceType").and_then(Value::as_str) == Some("purl")
                        && let Some(purl) = r.get("referenceLocator").and_then(Value::as_str)
                        && let Some(mut pkg) = parse_purl(purl, &source)
                    {
                        pkg.license = lic.clone();
                        out.push(pkg);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Parses a `pkg:<type>/<namespace>/<name>@<version>` PURL into a `Package`.
/// OS package purls written by the image scanner (`?distro=debian-12`,
/// `rhel-9`, `alpine-3.19`, `wolfi`), back to their OSV ecosystem.
fn parse_os_purl(ns_name: &str, version: &str, qualifiers: &str, source: &str) -> Option<Package> {
    let name = ns_name.rsplit('/').next()?.to_string();
    let q = |key: &str| {
        qualifiers
            .split('&')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
    };
    let distro = q("distro")?;
    let (id, ver) = match distro.rsplit_once('-') {
        Some((id, ver)) if ver.starts_with(|c: char| c.is_ascii_digit()) => (id, ver),
        _ => (distro, ""),
    };
    let id = match id {
        "rocky-linux" => "rocky",
        other => other,
    };
    let ecosystem = crate::scanners::code::image::os_ecosystem(id, ver)?;
    let version = match q("epoch") {
        Some(e) if e != "0" => format!("{e}:{version}"),
        _ => version.to_string(),
    };
    Some(Package {
        ecosystem,
        name,
        version,
        source: source.to_string(),
        license: None,
        purl_qualifiers: None,
    })
}

pub fn parse_purl(raw: &str, source: &str) -> Option<Package> {
    let rest = raw.strip_prefix("pkg:")?;
    let base = rest.split('#').next()?;
    let (no_qual, qualifiers) = base
        .split_once('?')
        .map_or((base, None), |(p, q)| (p, Some(q)));
    let (body, version) = no_qual.rsplit_once('@')?;
    let (kind, name_part) = body.split_once('/')?;
    if name_part.is_empty() || version.is_empty() {
        return None;
    }
    let decoded_name = name_part.replace("%40", "@").replace("%2F", "/");
    if matches!(kind, "deb" | "apk" | "rpm") {
        return parse_os_purl(&decoded_name, version, qualifiers.unwrap_or(""), source);
    }
    let (ecosystem, name) = match kind.to_ascii_lowercase().as_str() {
        "cargo" => ("crates.io", decoded_name),
        "npm" => ("npm", decoded_name),
        "pypi" => ("PyPI", decoded_name),
        "golang" => ("Go", decoded_name),
        "composer" => ("Packagist", decoded_name),
        "gem" => ("RubyGems", decoded_name),
        "maven" => ("Maven", decoded_name.replacen('/', ":", 1)),
        "nuget" => ("NuGet", decoded_name),
        "github" => ("github", decoded_name),
        "generic" => ("generic", decoded_name),
        "pub" => ("Pub", decoded_name),
        "hex" => ("Hex", decoded_name),
        "swift" => ("SwiftURL", decoded_name),
        "conan" => ("ConanCenter", decoded_name),
        "vcpkg" => ("vcpkg", decoded_name),
        _ => return None,
    };
    Some(Package {
        ecosystem,
        name,
        version: version.to_string(),
        source: source.to_string(),
        license: None,
        purl_qualifiers: qualifiers
            .filter(|_| matches!(ecosystem, "ConanCenter" | "conan" | "vcpkg"))
            .map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn os_purls_round_trip_to_osv_ecosystems() {
        let p = parse_purl(
            "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&distro=rhel-9",
            "sbom",
        )
        .unwrap();
        assert_eq!(p.ecosystem, "Red Hat:enterprise_linux:9");
        assert_eq!(p.version, "1:3.0.7-27.el9");
        assert_eq!(
            p.purl(),
            "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1&distro=rhel-9"
        );
        let u = parse_purl(
            "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04",
            "s",
        )
        .unwrap();
        assert_eq!(u.ecosystem, "Ubuntu:22.04:LTS");
        let r = parse_purl(
            "pkg:rpm/rocky-linux/bash@5.1.8-9.el9?distro=rocky-linux-9",
            "s",
        )
        .unwrap();
        assert_eq!(r.ecosystem, "Rocky Linux:9");
        assert!(parse_purl("pkg:deb/debian/x@1?distro=plan9-1", "s").is_none());
    }

    use super::*;

    #[test]
    fn parses_cyclonedx_and_spdx_purls() {
        let dir = tempfile::tempdir().unwrap();
        let cdx = dir.path().join("app.cdx.json");
        std::fs::write(
            &cdx,
            r#"{"bomFormat":"CycloneDX","components":[
                {"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"},
                {"name":"core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                {"name":"scope","version":"1.0.0","purl":"pkg:npm/%40types/node@1.0.0"}
            ]}"#,
        )
        .unwrap();
        let pkgs = packages_from_sbom(&cdx).unwrap();
        assert_eq!(pkgs.len(), 3);
        assert_eq!(
            (pkgs[0].ecosystem, pkgs[0].name.as_str()),
            ("npm", "lodash")
        );
        assert_eq!(
            (pkgs[1].ecosystem, pkgs[1].name.as_str()),
            ("Maven", "org.apache.logging.log4j:log4j-core")
        );
        assert_eq!(pkgs[2].name, "@types/node");
    }

    #[test]
    fn packages_from_sbom_extracts_nested_and_licenses() {
        let dir = tempfile::tempdir().unwrap();
        let cdx = dir.path().join("app.cdx.json");
        std::fs::write(
            &cdx,
            r#"{
                "bomFormat": "CycloneDX",
                "components": [
                    {
                        "name": "serde",
                        "version": "1.0.200",
                        "purl": "pkg:cargo/serde@1.0.200",
                        "licenses": [{"expression": "MIT OR Apache-2.0"}],
                        "components": [
                            {
                                "name": "gpl-lib",
                                "version": "2.0.0",
                                "purl": "pkg:npm/gpl-lib@2.0.0",
                                "licenses": [{"license": {"id": "GPL-3.0-only"}}]
                            }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();
        let pkgs = packages_from_sbom(&cdx).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "serde");
        assert_eq!(pkgs[0].license.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(pkgs[1].name, "gpl-lib");
        assert_eq!(pkgs[1].license.as_deref(), Some("GPL-3.0-only"));
    }
}
