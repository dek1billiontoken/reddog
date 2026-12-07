//! Native software composition analysis: lockfile inventory matched against
//! OSV.dev advisories. Only advisory *data* is fetched; nothing is executed.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;

use super::inventory::Package;
use crate::intel::cvss;
use crate::intel::http::HttpClient;
use crate::intel::offline_osv::OfflineOsvDb;
use crate::intel::osv::{OsvClient, Query, Vuln};
use crate::model::{Category, Finding, Location, Severity};

pub const SCANNER: &str = "deps";

/// CVSS v3 vector first (computed locally), then the advisory database's own
/// rating. Informational advisories (e.g. unmaintained crates) are Low.
/// Anything else unrated is Medium and says so, rather than being silently
/// downgraded to Info.
fn severity_of(v: &Vuln) -> (Severity, Option<f64>, bool) {
    if v.informational().is_some() {
        return (Severity::Low, None, false);
    }
    if let Some(score) = v.cvss_v3_vector().and_then(cvss::base_score_v3) {
        return (Severity::from_cvss(score as f32), Some(score), false);
    }
    match v.database_severity() {
        Some(s) => (Severity::parse_loose(&s).max(Severity::Low), None, false),
        None => (Severity::Medium, None, true),
    }
}

fn cves_of(v: &Vuln) -> Vec<String> {
    std::iter::once(&v.id)
        .chain(&v.aliases)
        .filter(|a| a.starts_with("CVE-"))
        .cloned()
        .collect()
}

/// The same issue is often published under several IDs (GHSA, PYSEC, RUSTSEC,
/// CVE). Prefer GHSA (carries severity) and drop advisories that alias one
/// already reported for the package.
fn rank(id: &str) -> u8 {
    match id.split('-').next().unwrap_or("") {
        "GHSA" => 0,
        "CVE" => 2,
        _ => 1,
    }
}

/// `scanner` names the reporting scanner (`deps`, `image`, `binaries`) so
/// the same CVE in a lockfile and in an image stay distinct findings.
pub fn build_findings(
    scanner: &str,
    packages: &[Package],
    ids_per_package: &[Vec<String>],
    vulns: &HashMap<String, Vuln>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (pkg, ids) in packages.iter().zip(ids_per_package) {
        let all_ids: Vec<&String> = ids.iter().collect();
        let mut ids: Vec<&String> = ids.iter().collect();
        ids.sort_by_key(|id| (rank(id), id.as_str()));
        let mut seen: HashSet<String> = HashSet::new();
        for id in ids {
            if seen.contains(id) {
                continue;
            }
            let Some(v) = vulns.get(id) else {
                continue;
            };
            if v.aliases.iter().any(|a| seen.contains(a)) {
                continue;
            }
            seen.insert(v.id.clone());
            seen.extend(v.aliases.iter().cloned());

            let (severity, score, unrated) = severity_of(v);
            let fixed = v.fixed_versions(pkg.ecosystem, &pkg.name);
            let title = if v.summary.trim().is_empty() {
                format!("{} in {}@{}", v.id, pkg.name, pkg.version)
            } else {
                format!("{}: {}", v.id, v.summary.trim())
            };
            let mut desc = format!(
                "{} {}@{} ({})",
                pkg.ecosystem, pkg.name, pkg.version, pkg.source
            );
            if let Some(s) = score {
                desc.push_str(&format!(". CVSS v3 base score {s:.1}"));
            }
            if unrated {
                desc.push_str(". Advisory has no severity rating; defaulted to medium");
            }
            if let Some(kind) = v.informational() {
                desc.push_str(&format!(
                    ". Informational advisory ({kind}), not a known exploitable flaw"
                ));
            }
            if !v.details.trim().is_empty() {
                let details: String = v.details.trim().chars().take(600).collect();
                desc.push_str(&format!(".\n\n{details}"));
            }
            let remediation = if fixed.is_empty() {
                "No fixed version published; assess exposure, pin or replace the package."
                    .to_string()
            } else {
                format!("Upgrade {} to {} or later.", pkg.name, fixed.join(" / "))
            };
            out.push(
                Finding::new(
                    scanner,
                    v.id.clone(),
                    Category::Vulnerability,
                    severity,
                    title,
                    Location::Package {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        target: pkg.source.clone(),
                    },
                )
                .description(desc)
                .remediation(remediation)
                .fixed_versions(fixed)
                .ecosystem(pkg.ecosystem)
                .cves(cves_of(v))
                .references(
                    std::iter::once(format!("https://osv.dev/vulnerability/{}", v.id))
                        .chain(v.references.iter().take(5).map(|r| r.url.clone())),
                ),
            );
            if let Some(f) = out.last_mut() {
                // The same flaw under another ID (GHSA vs RUSTSEC) may be the
                // one that names the vulnerable functions.
                let mut syms = v.vulnerable_symbols(pkg.ecosystem, &pkg.name);
                for other in all_ids.iter().filter_map(|id| vulns.get(*id)) {
                    if other.id != v.id
                        && (v.aliases.contains(&other.id) || other.aliases.contains(&v.id))
                    {
                        syms.extend(other.vulnerable_symbols(pkg.ecosystem, &pkg.name));
                    }
                }
                syms.sort();
                syms.dedup();
                f.vulnerable_symbols = syms;
            }
        }
    }
    out
}

/// Queries OSV for packages in supported ecosystems. Returns findings plus non-fatal warnings
/// (advisories that could not be fetched).
pub async fn scan(
    scanner: &str,
    http: &HttpClient,
    osv_url: &str,
    packages: &[Package],
) -> Result<(Vec<Finding>, Vec<String>)> {
    let packages: Vec<_> = packages
        .iter()
        .filter(|p| p.is_osv_supported())
        .cloned()
        .collect();
    if packages.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let client = OsvClient::new(http, osv_url);
    let queries: Vec<Query> = packages
        .iter()
        .map(|p| Query {
            ecosystem: p.ecosystem,
            name: &p.name,
            version: &p.version,
        })
        .collect();
    let ids = client.query_batch(&queries).await?;
    let all: HashSet<String> = ids.iter().flatten().cloned().collect();
    let (vulns, errors) = client.fetch_all(all).await;
    Ok((build_findings(scanner, &packages, &ids, &vulns), errors))
}

/// Matches packages against a local offline OSV database in `intel_dir`.
/// Returns `Ok(None)` when no offline OSV data exists in `intel_dir`.
pub fn scan_offline(
    scanner: &str,
    intel_dir: &Path,
    packages: &[Package],
) -> Result<Option<(Vec<Finding>, Vec<String>)>> {
    let mut ecos: Vec<&str> = packages.iter().map(|p| p.ecosystem).collect();
    ecos.sort_unstable();
    ecos.dedup();
    let Some((db, warnings)) = OfflineOsvDb::load_for(intel_dir, &ecos)? else {
        return Ok(None);
    };
    if packages.is_empty() {
        return Ok(Some((Vec::new(), warnings)));
    }
    let ids = db.match_packages(packages);
    Ok(Some((
        build_findings(scanner, packages, &ids, &db.vulns),
        warnings,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(json: &str) -> Vuln {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn severity_fallbacks_and_alias_dedupe() {
        let pkg = Package {
            ecosystem: "PyPI",
            name: "django".into(),
            version: "3.2.0".into(),
            source: "requirements.txt".into(),
            license: None,
            purl_qualifiers: None,
        };
        let ghsa = vuln(
            r#"{"id":"GHSA-aaaa","summary":"SQL injection","aliases":["CVE-2021-1","PYSEC-1"],
            "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected":[{"package":{"name":"django","ecosystem":"PyPI"},
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.2.5"}]}]}]}"#,
        );
        let pysec = vuln(r#"{"id":"PYSEC-1","aliases":["CVE-2021-1"]}"#);
        let unrated = vuln(r#"{"id":"PYSEC-9","summary":"Something"}"#);
        let rated_db = vuln(r#"{"id":"GHSA-bbbb","database_specific":{"severity":"LOW"}}"#);
        let unmaintained = vuln(
            r#"{"id":"RUSTSEC-2026-1","affected":[{"database_specific":{"informational":"unmaintained"}}]}"#,
        );
        let vulns: HashMap<String, Vuln> = [ghsa, pysec, unrated, rated_db, unmaintained]
            .into_iter()
            .map(|v| (v.id.clone(), v))
            .collect();
        let ids = vec![vec![
            "PYSEC-1".to_string(),
            "GHSA-aaaa".into(),
            "PYSEC-9".into(),
            "GHSA-bbbb".into(),
            "RUSTSEC-2026-1".into(),
        ]];
        let f = build_findings(SCANNER, &[pkg], &ids, &vulns);
        let got: Vec<(&str, Severity)> =
            f.iter().map(|f| (f.rule_id.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            vec![
                ("GHSA-aaaa", Severity::Critical),
                ("GHSA-bbbb", Severity::Low),
                ("PYSEC-9", Severity::Medium),
                ("RUSTSEC-2026-1", Severity::Low)
            ]
        );
        assert_eq!(f[0].cve, vec!["CVE-2021-1"]);
        assert!(f[0].remediation.as_deref().unwrap().contains("3.2.5"));
        assert!(f[2].description.contains("no severity rating"));
    }

    #[test]
    fn offline_scan_reads_local_osv_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let pkgs = vec![Package {
            ecosystem: "npm",
            name: "lodash".into(),
            version: "4.17.20".into(),
            source: "package-lock.json".into(),
            license: None,
            purl_qualifiers: None,
        }];
        assert!(scan_offline(SCANNER, dir.path(), &pkgs).unwrap().is_none());

        let osv_dir = dir.path().join("osv");
        std::fs::create_dir_all(&osv_dir).unwrap();
        std::fs::write(
            osv_dir.join("advisories.jsonl"),
            r#"{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","aliases":["CVE-2021-23337"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"#,
        )
        .unwrap();

        let (findings, warnings) = scan_offline(SCANNER, dir.path(), &pkgs).unwrap().unwrap();
        assert!(warnings.is_empty());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "GHSA-35jh-r3h4-6jhm");
        assert_eq!(findings[0].cve, vec!["CVE-2021-23337"]);
    }
}
