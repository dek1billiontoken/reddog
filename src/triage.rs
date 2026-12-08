//! Collapse repeated findings and turn exploitation signals into a fix order.
//!
//! Nothing is removed here: a finding that repeats another one keeps its
//! fingerprint so baselines and suppressions stay stable, and only gains
//! `duplicate_of`.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::model::{Category, Finding, Location, Priority, Severity, Triage};

pub fn annotate(findings: &mut [Finding]) {
    mark_duplicates(findings);
    for finding in findings.iter_mut() {
        finding.triage = Some(assess(finding));
    }
}

/// Package vulnerabilities reported by more than one scanner (deps, image,
/// binaries) are the same issue for the reader.
fn mark_duplicates(findings: &mut [Finding]) {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, finding) in findings.iter().enumerate() {
        if finding.status.is_some() || finding.category != Category::Vulnerability {
            continue;
        }
        if finding.cve.is_empty() {
            continue;
        }
        groups
            .entry(duplicate_key(finding))
            .or_default()
            .push(index);
    }
    for indexes in groups.into_values().filter(|indexes| indexes.len() > 1) {
        let mut ranked = indexes;
        ranked.sort_by_key(|&index| {
            let finding = &findings[index];
            (
                Reverse(finding.severity),
                scanner_rank(&finding.scanner),
                finding.fingerprint.clone(),
            )
        });
        let primary = findings[ranked[0]].fingerprint.clone();
        for index in &ranked[1..] {
            findings[*index].duplicate_of = Some(primary.clone());
        }
    }
}

fn duplicate_key(finding: &Finding) -> String {
    let mut cves: Vec<String> = finding
        .cve
        .iter()
        .map(|cve| cve.trim().to_ascii_uppercase())
        .filter(|cve| !cve.is_empty())
        .collect();
    cves.sort();
    cves.dedup();
    let package = match &finding.location {
        Location::Package { name, version, .. } => {
            format!("pkg:{}@{}", name.to_ascii_lowercase(), version)
        }
        location => format!("loc:{location}"),
    };
    format!("{}|{package}", cves.join(","))
}

/// The scanner whose text a reader should see first.
fn scanner_rank(scanner: &str) -> u8 {
    match scanner {
        "deps" => 0,
        "sbom" => 1,
        "image" => 2,
        "binaries" => 3,
        _ => 4,
    }
}

fn assess(finding: &Finding) -> Triage {
    let exploit = finding.exploit.as_ref();
    let kev = exploit.is_some_and(|e| e.kev);
    let ransomware = exploit.is_some_and(|e| e.ransomware);
    let epss = exploit.and_then(|e| e.epss);
    let leaked_secret = finding.category == Category::Secret && finding.severity >= Severity::High;

    let mut reasons = Vec::new();
    if kev {
        reasons.push("CISA KEV".to_string());
    }
    if ransomware {
        reasons.push("ransomware campaign".to_string());
    }
    if leaked_secret {
        reasons.push("leaked secret".to_string());
    }
    if let Some(probability) = epss.filter(|probability| *probability >= 0.05) {
        reasons.push(format!("EPSS {:.0}%", probability * 100.0));
    }

    use crate::model::ReachabilityStatus as R;
    let reach = finding.reachability.as_ref().map(|r| r.status);
    match reach {
        Some(R::Referenced) => match finding
            .reachability
            .as_ref()
            .and_then(|r| r.call_path.as_ref())
        {
            Some(c) if c.reached => reasons.push(format!(
                "vulnerable function reachable from {}",
                c.path
                    .first()
                    .map(String::as_str)
                    .unwrap_or("an entry point")
            )),
            Some(_) => reasons.push(
                "vulnerable function referenced, no call path from an entry point".to_string(),
            ),
            None => reasons.push("vulnerable function referenced".to_string()),
        },
        Some(R::NotImported) => reasons.push("direct dependency not imported".to_string()),
        _ => {}
    }

    // A high-confidence false-positive verdict from `reddog ai-review` drops
    // the finding to track, unless it is known to be exploited.
    let ai_false_positive = finding.ai_review.as_ref().is_some_and(|r| {
        r.verdict == crate::model::AiVerdict::FalsePositive
            && r.confidence == crate::model::AiConfidence::High
    });
    if ai_false_positive {
        reasons.push("AI review: likely false positive".to_string());
    }

    let now = kev
        || ransomware
        || leaked_secret
        || (finding.severity == Severity::Critical && epss.is_some_and(|p| p >= 0.1));
    let soon = finding.severity >= Severity::High
        || epss.is_some_and(|p| p >= 0.05)
        || (finding.severity == Severity::Medium && epss.is_some_and(|p| p >= 0.01));
    // A referenced vulnerable function is worth fixing this cycle; an
    // unimported direct dependency drops to track unless the flaw is known
    // to be exploited or critical (source search can miss indirect use).
    // When the call graph found no path from an entry point, the reference
    // keeps its severity-based priority but does not get this bump.
    let unreached = finding
        .reachability
        .as_ref()
        .and_then(|r| r.call_path.as_ref())
        .is_some_and(|c| !c.reached);
    let soon = soon || (reach == Some(R::Referenced) && !unreached);
    let demote = reach == Some(R::NotImported) && finding.severity < Severity::Critical;
    let now = now && !(ai_false_positive && !kev && !ransomware);
    let demote = demote || ai_false_positive;
    let priority = if now {
        Priority::Now
    } else if soon && !demote {
        Priority::Soon
    } else {
        Priority::Track
    };
    Triage {
        priority,
        actionable: priority != Priority::Track,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reachability_moves_priority() {
        use crate::model::{Location, Reachability, ReachabilityStatus};
        let mk = |sev, status| {
            let mut f = Finding::new(
                "deps",
                "GO-1",
                Category::Vulnerability,
                sev,
                "t",
                Location::Package {
                    name: "x".into(),
                    version: "1".into(),
                    target: "go.mod".into(),
                },
            );
            f.reachability = Some(Reachability {
                status,
                evidence: vec![],
                call_path: None,
            });
            assess(&f)
        };
        let t = mk(Severity::Medium, ReachabilityStatus::Referenced);
        assert_eq!(t.priority, Priority::Soon);
        assert!(t.reasons.iter().any(|r| r.contains("referenced")));
        assert_eq!(
            mk(Severity::High, ReachabilityStatus::NotImported).priority,
            Priority::Track
        );
        // Critical stays, whatever the source search says.
        assert_eq!(
            mk(Severity::Critical, ReachabilityStatus::NotImported).priority,
            Priority::Soon
        );
    }

    use super::*;
    use crate::model::ExploitIntel;

    fn package_finding(scanner: &str, cve: &str, version: &str, severity: Severity) -> Finding {
        let mut finding = Finding::new(
            scanner,
            cve,
            Category::Vulnerability,
            severity,
            "OpenSSL issue",
            Location::Package {
                name: "openssl".into(),
                version: version.into(),
                target: format!("target:{scanner}"),
            },
        );
        finding.cve = vec![cve.into()];
        finding
    }

    #[test]
    fn kev_is_now_and_plain_medium_is_tracked() {
        let mut urgent = package_finding("deps", "CVE-2024-0001", "1.0", Severity::High);
        urgent.exploit = Some(ExploitIntel {
            kev: true,
            ..Default::default()
        });
        let calm = package_finding("deps", "CVE-2024-0002", "1.0", Severity::Medium);
        let mut findings = vec![urgent, calm];
        annotate(&mut findings);
        assert_eq!(findings[0].triage.as_ref().unwrap().priority, Priority::Now);
        assert!(findings[0].triage.as_ref().unwrap().actionable);
        assert!(
            findings[0]
                .triage
                .as_ref()
                .unwrap()
                .reasons
                .contains(&"CISA KEV".to_string())
        );
        assert_eq!(
            findings[1].triage.as_ref().unwrap().priority,
            Priority::Track
        );
        assert!(!findings[1].triage.as_ref().unwrap().actionable);
    }

    #[test]
    fn high_epss_raises_a_medium_finding() {
        let mut finding = package_finding("deps", "CVE-2024-0003", "1.0", Severity::Medium);
        finding.exploit = Some(ExploitIntel {
            epss: Some(0.2),
            ..Default::default()
        });
        let mut findings = vec![finding];
        annotate(&mut findings);
        let triage = findings[0].triage.as_ref().unwrap();
        assert_eq!(triage.priority, Priority::Soon);
        assert_eq!(triage.reasons, vec!["EPSS 20%".to_string()]);
    }

    #[test]
    fn the_package_scanner_represents_a_repeated_cve() {
        let mut findings = vec![
            package_finding("binaries", "CVE-2024-0004", "3.0.1", Severity::High),
            package_finding("deps", "CVE-2024-0004", "3.0.1", Severity::High),
            package_finding("deps", "CVE-2024-0004", "3.0.2", Severity::High),
        ];
        annotate(&mut findings);
        let binary = findings[0].duplicate_of.clone().unwrap();
        assert_eq!(binary, findings[1].fingerprint);
        assert!(findings[1].duplicate_of.is_none());
        assert!(findings[2].duplicate_of.is_none());
    }

    #[test]
    fn summary_counts_unique_and_actionable_findings() {
        let mut findings = vec![
            package_finding("deps", "CVE-2024-0005", "1.0", Severity::High),
            package_finding("image", "CVE-2024-0005", "1.0", Severity::High),
            package_finding("deps", "CVE-2024-0006", "1.0", Severity::Low),
        ];
        annotate(&mut findings);
        let summary = crate::model::Summary::from_findings(&findings);
        assert_eq!(summary.active, 3);
        assert_eq!(summary.unique_active, 2);
        assert_eq!(summary.duplicates, 1);
        assert_eq!(summary.actionable, 2);
        assert_eq!(summary.by_priority[&Priority::Soon], 2);
        assert_eq!(summary.by_priority[&Priority::Track], 1);
    }
}
