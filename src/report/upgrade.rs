//! Per-component upgrade plan, in the spirit of SCA tools' "short-term fix"
//! guidance: for each vulnerable package, the lowest published fix version
//! that clears every advisory reported against the installed version.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::intel::offline_osv::OfflineOsvDb;
use crate::intel::osv::{OsvClient, Query, Vuln};
use crate::intel::version;
use crate::model::{Category, Finding, Location, Severity};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpgradeAdvice {
    pub package: String,
    pub current: String,
    pub target: String,
    /// Where the package was found (lockfile, image, binary).
    pub source: String,
    /// Lowest version that fixes every advisory with a published fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended: Option<String>,
    /// Advisories the recommended version resolves.
    pub resolves: Vec<String>,
    /// Advisories without a fix newer than the installed version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
    pub max_severity: Severity,
    #[serde(default)]
    pub kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Whether `recommended` was checked against the advisory database:
    /// true when it has no known advisory, false when some remain (listed in
    /// `recommended_advisories`), absent when it was not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_advisories: Vec<String>,
}

/// The fix that applies to `current`: the lowest published fix newer than
/// it. Advisories list one fix per release line (e.g. 2.12.2 and 2.15.0), so
/// the lowest newer one is the nearest upgrade on or above that line.
fn nearest_fix<'a>(eco: &str, current: &str, fixes: &'a [String]) -> Option<&'a str> {
    fixes
        .iter()
        .map(String::as_str)
        .filter(|f| version::compare(eco, f, current) == Ordering::Greater)
        .min_by(|a, b| version::compare(eco, a, b))
}

/// Groups active package advisories by component and picks the highest of
/// the nearest fixes. Suppressed, baselined and duplicate findings are
/// ignored; the order is most severe first, then by package name.
pub fn plan(findings: &[Finding]) -> Vec<UpgradeAdvice> {
    let mut groups: BTreeMap<(String, String, String), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        if f.category != Category::Vulnerability || !f.is_active() || f.duplicate_of.is_some() {
            continue;
        }
        if let Location::Package {
            name,
            version,
            target,
        } = &f.location
        {
            groups
                .entry((name.clone(), version.clone(), target.clone()))
                .or_default()
                .push(f);
        }
    }
    let mut out: Vec<UpgradeAdvice> = groups
        .into_iter()
        .map(|((package, current, source), fs)| {
            let eco = fs
                .iter()
                .find_map(|f| f.ecosystem.clone())
                .unwrap_or_default();
            let mut recommended: Option<&str> = None;
            let mut resolves = Vec::new();
            let mut unresolved = Vec::new();
            for f in &fs {
                match nearest_fix(&eco, &current, &f.fixed_versions) {
                    Some(fix) => {
                        resolves.push(f.rule_id.clone());
                        if recommended
                            .is_none_or(|r| version::compare(&eco, fix, r) == Ordering::Greater)
                        {
                            recommended = Some(fix);
                        }
                    }
                    None => unresolved.push(f.rule_id.clone()),
                }
            }
            resolves.sort();
            unresolved.sort();
            UpgradeAdvice {
                target: format!("{package}@{current}"),
                package,
                current,
                source,
                recommended: recommended.map(String::from),
                resolves,
                unresolved,
                max_severity: fs
                    .iter()
                    .map(|f| f.severity)
                    .max()
                    .unwrap_or(Severity::Info),
                kev: fs.iter().any(|f| f.exploit.as_ref().is_some_and(|e| e.kev)),
                ecosystem: fs.iter().find_map(|f| f.ecosystem.clone()),
                verified: None,
                recommended_advisories: Vec::new(),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.kev
            .cmp(&a.kev)
            .then(b.max_severity.cmp(&a.max_severity))
            .then(a.package.cmp(&b.package))
    });
    out
}

/// Where advisories for a candidate version come from.
pub enum AdvisorySource<'a> {
    Online(OsvClient<'a>),
    Offline(&'a OfflineOsvDb),
}

impl AdvisorySource<'_> {
    async fn lookup(
        &self,
        queries: &[(String, String, String)],
    ) -> anyhow::Result<(Vec<Vec<String>>, HashMap<String, Vuln>)> {
        match self {
            AdvisorySource::Offline(db) => {
                let ids: Vec<Vec<String>> = queries
                    .iter()
                    .map(|(e, n, v)| db.match_one(e, n, v))
                    .collect();
                let vulns = ids
                    .iter()
                    .flatten()
                    .filter_map(|id| db.vulns.get(id).map(|v| (id.clone(), v.clone())))
                    .collect();
                Ok((ids, vulns))
            }
            AdvisorySource::Online(client) => {
                let q: Vec<Query> = queries
                    .iter()
                    .map(|(e, n, v)| Query {
                        ecosystem: crate::intel::osv::intern_ecosystem(e),
                        name: n,
                        version: v,
                    })
                    .collect();
                let ids = client.query_batch(&q).await?;
                let all: HashSet<String> = ids.iter().flatten().cloned().collect();
                let (vulns, _) = client.fetch_all(all).await;
                Ok((ids, vulns))
            }
        }
    }
}

/// Rounds of "recommended version is itself vulnerable, move to its fix".
const VERIFY_ROUNDS: usize = 3;

/// Checks each recommended version against the advisory database. When the
/// recommendation is still affected, it moves up to the nearest fix of the
/// remaining advisories, up to `VERIFY_ROUNDS` times; whatever still
/// affects the final recommendation is listed. Returns a warning when the
/// database could not be queried; advice is then left unverified.
pub async fn verify(plan: &mut [UpgradeAdvice], source: &AdvisorySource<'_>) -> Option<String> {
    let mut pending: Vec<usize> = (0..plan.len())
        .filter(|&i| plan[i].recommended.is_some() && plan[i].ecosystem.is_some())
        .collect();
    for round in 0..VERIFY_ROUNDS {
        if pending.is_empty() {
            break;
        }
        let queries: Vec<(String, String, String)> = pending
            .iter()
            .map(|&i| {
                let a = &plan[i];
                (
                    a.ecosystem.clone().unwrap_or_default(),
                    a.package.clone(),
                    a.recommended.clone().unwrap_or_default(),
                )
            })
            .collect();
        let (ids, vulns) = match source.lookup(&queries).await {
            Ok(r) => r,
            Err(e) => return Some(format!("upgrade plan not verified: {e:#}")),
        };
        let mut next = Vec::new();
        for (&i, found) in pending.iter().zip(ids) {
            let a = &mut plan[i];
            let current = a.recommended.clone().unwrap_or_default();
            if found.is_empty() {
                a.verified = Some(true);
                a.recommended_advisories.clear();
                continue;
            }
            let eco = a.ecosystem.clone().unwrap_or_default();
            let bump = found
                .iter()
                .filter_map(|id| vulns.get(id))
                .filter_map(|v| {
                    let fixes = v.fixed_versions(&eco, &a.package);
                    nearest_fix(&eco, &current, &fixes).map(String::from)
                })
                .max_by(|x, y| version::compare(&eco, x, y));
            match bump {
                Some(v) if round + 1 < VERIFY_ROUNDS => {
                    a.recommended = Some(v);
                    next.push(i);
                }
                _ => {
                    a.verified = Some(false);
                    a.recommended_advisories = found;
                    a.recommended_advisories.sort();
                }
            }
        }
        pending = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adv(id: &str, sev: Severity, fixes: &[&str]) -> Finding {
        Finding::new(
            "deps",
            id,
            Category::Vulnerability,
            sev,
            id,
            Location::Package {
                name: "log4j-core".into(),
                version: "2.14.1".into(),
                target: "pom.xml".into(),
            },
        )
        .fixed_versions(fixes.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn picks_highest_nearest_fix_and_lists_unfixed() {
        let fs = vec![
            adv("GHSA-a", Severity::Critical, &["2.15.0", "2.12.2"]),
            adv("GHSA-b", Severity::High, &["2.16.0", "2.12.2"]),
            adv("GHSA-c", Severity::Medium, &["2.17.1", "2.12.4"]),
            adv("GHSA-d", Severity::Low, &[]),
            adv("GHSA-old", Severity::Low, &["2.0.0"]),
        ];
        let p = plan(&fs);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].recommended.as_deref(), Some("2.17.1"));
        assert_eq!(p[0].resolves, vec!["GHSA-a", "GHSA-b", "GHSA-c"]);
        assert_eq!(p[0].unresolved, vec!["GHSA-d", "GHSA-old"]);
        assert_eq!(p[0].max_severity, Severity::Critical);
    }

    #[tokio::test]
    async fn verify_bumps_past_advisories_of_the_recommendation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("osv")).unwrap();
        // 2.15.0 (first fix) is itself hit by an advisory fixed in 2.17.1;
        // 2.17.1 is clean.
        std::fs::write(
            dir.path().join("osv/a.jsonl"),
            concat!(
                r#"{"id":"GHSA-a","affected":[{"package":{"name":"log4j-core","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.15.0"}]}]}]}"#,
                "\n",
                r#"{"id":"GHSA-b","affected":[{"package":{"name":"log4j-core","ecosystem":"Maven"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.17.1"}]}]}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let (db, _) = OfflineOsvDb::load(dir.path()).unwrap().unwrap();
        let mut p = plan(&[adv("GHSA-a", Severity::Critical, &["2.15.0"]).ecosystem("Maven")]);
        assert_eq!(p[0].recommended.as_deref(), Some("2.15.0"));
        assert!(
            verify(&mut p, &AdvisorySource::Offline(&db))
                .await
                .is_none()
        );
        assert_eq!(p[0].recommended.as_deref(), Some("2.17.1"));
        assert_eq!(p[0].verified, Some(true));
        assert!(p[0].recommended_advisories.is_empty());
    }

    #[test]
    fn ignores_non_package_and_duplicate_findings() {
        let mut dup = adv("GHSA-a", Severity::High, &["2.15.0"]);
        dup.duplicate_of = Some("x".into());
        assert!(plan(&[dup]).is_empty());
    }
}
