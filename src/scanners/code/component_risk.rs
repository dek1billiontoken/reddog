//! Operational risk of components: dependencies whose project shows no
//! recent releases, or whose installed version is old and behind the
//! registry's current version. Release metadata comes from deps.dev.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use super::inventory::Package;
use crate::intel::depsdev::ReleaseInfo;
use crate::model::{Category, Finding, Location, Severity};

pub const SCANNER: &str = "component-risk";
/// No release of any version for this long suggests an inactive project.
const INACTIVE_DAYS: i64 = 2 * 365;
/// Installed release older than this, with newer releases available.
const OUTDATED_DAYS: i64 = 3 * 365;

#[derive(Debug, Serialize)]
pub struct ComponentRisk<'a> {
    pub ecosystem: &'a str,
    pub name: &'a str,
    pub source: &'a str,
    #[serde(flatten)]
    pub release: &'a ReleaseInfo,
}

fn location(p: &Package) -> Location {
    Location::Package {
        name: p.name.clone(),
        version: p.version.clone(),
        target: p.source.clone(),
    }
}

fn day(d: DateTime<Utc>) -> String {
    d.format("%Y-%m-%d").to_string()
}

pub fn findings(pkgs: &[(&Package, &ReleaseInfo)], now: DateTime<Utc>) -> Vec<Finding> {
    let mut out = Vec::new();
    for (p, r) in pkgs {
        if let Some(last) = r.last_release
            && now - last > Duration::days(INACTIVE_DAYS)
        {
            out.push(
                Finding::new(
                    SCANNER,
                    "component.inactive",
                    Category::Information,
                    Severity::Low,
                    format!("No release of {} since {}", p.name, day(last)),
                    location(p),
                )
                .description(format!(
                    "{} {} has had no new release for more than {} years (last: {}). An \
                     inactive project may not ship fixes for future vulnerabilities.",
                    p.ecosystem,
                    p.name,
                    INACTIVE_DAYS / 365,
                    day(last)
                ))
                .remediation(
                    "Check whether the project is still maintained; plan a replacement or an \
                     internal fork if it is not.",
                ),
            );
            continue;
        }
        if let (Some(published), Some(latest)) = (r.installed_published, &r.latest)
            && r.versions_behind > 0
            && now - published > Duration::days(OUTDATED_DAYS)
        {
            out.push(
                Finding::new(
                    SCANNER,
                    "component.outdated",
                    Category::Information,
                    Severity::Low,
                    format!(
                        "{}@{} is {} releases behind {latest}",
                        p.name, p.version, r.versions_behind
                    ),
                    location(p),
                )
                .description(format!(
                    "{} {} {} was released on {}, more than {} years ago, and {} newer stable \
                     releases exist up to {latest}.",
                    p.ecosystem,
                    p.name,
                    p.version,
                    day(published),
                    OUTDATED_DAYS / 365,
                    r.versions_behind
                ))
                .remediation(format!("Plan an upgrade of {} toward {latest}.", p.name)),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::code::inventory::pkg;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn info(installed: &str, last: &str, behind: usize) -> ReleaseInfo {
        ReleaseInfo {
            installed: "1.0.0".into(),
            installed_published: Some(at(installed)),
            latest: Some("2.0.0".into()),
            latest_published: Some(at(last)),
            last_release: Some(at(last)),
            versions_behind: behind,
            installed_known: true,
        }
    }

    #[test]
    fn flags_inactive_then_outdated() {
        let now = at("2026-12-01T00:00:00Z");
        let p = pkg("npm", "x", "1.0.0", "package-lock.json");
        let inactive = info("2018-01-01T00:00:00Z", "2020-01-01T00:00:00Z", 3);
        let outdated = info("2020-01-01T00:00:00Z", "2026-06-01T00:00:00Z", 5);
        let fresh = info("2025-01-01T00:00:00Z", "2026-06-01T00:00:00Z", 5);
        let current = info("2020-01-01T00:00:00Z", "2026-06-01T00:00:00Z", 0);
        let f = findings(
            &[
                (&p, &inactive),
                (&p, &outdated),
                (&p, &fresh),
                (&p, &current),
            ],
            now,
        );
        let ids: Vec<&str> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["component.inactive", "component.outdated"]);
        assert!(f[1].title.contains("5 releases behind 2.0.0"));
    }
}
