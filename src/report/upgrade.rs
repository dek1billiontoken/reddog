//! Per-component upgrade plan, in the spirit of SCA tools' "short-term fix"
//! guidance: for each vulnerable package, the lowest published fix version
//! that clears every advisory reported against the installed version.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::intel::offline_osv::cmp_version;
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
}

/// The fix that applies to `current`: the lowest published fix newer than
/// it. Advisories list one fix per release line (e.g. 2.12.2 and 2.15.0), so
/// the lowest newer one is the nearest upgrade on or above that line.
fn nearest_fix<'a>(current: &str, fixes: &'a [String]) -> Option<&'a str> {
    fixes
        .iter()
        .map(String::as_str)
        .filter(|f| cmp_version(f, current) == Ordering::Greater)
        .min_by(|a, b| cmp_version(a, b))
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
            let mut recommended: Option<&str> = None;
            let mut resolves = Vec::new();
            let mut unresolved = Vec::new();
            for f in &fs {
                match nearest_fix(&current, &f.fixed_versions) {
                    Some(fix) => {
                        resolves.push(f.rule_id.clone());
                        if recommended.is_none_or(|r| cmp_version(fix, r) == Ordering::Greater) {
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

    #[test]
    fn ignores_non_package_and_duplicate_findings() {
        let mut dup = adv("GHSA-a", Severity::High, &["2.15.0"]);
        dup.duplicate_of = Some("x".into());
        assert!(plan(&[dup]).is_empty());
    }
}
