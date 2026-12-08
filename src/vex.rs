//! `reddog vex`: OpenVEX v0.2.0 document from a saved report.
//!
//! One statement per (vulnerability, status) with every affected product
//! (package URL). Status is derived conservatively:
//! - `not_affected` only when reddog itself showed the package is never
//!   imported (`reachability: not_imported`) or a suppression reason starts
//!   with an OpenVEX justification name (`vulnerable_code_not_present: ...`);
//! - `under_investigation` for other suppressions;
//! - `affected` otherwise, with the fix versions as the action statement.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::model::{Finding, FindingStatus, Location, ReachabilityStatus, Report};
use crate::scanners::code::inventory::Package;

const JUSTIFICATIONS: &[&str] = &[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    vuln: String,
    status: &'static str,
    justification: Option<&'static str>,
    note: String,
}

pub fn build(report: &Report, author: &str) -> Value {
    let mut groups: BTreeMap<Key, Vec<String>> = BTreeMap::new();
    for f in &report.findings {
        if f.duplicate_of.is_some() {
            continue;
        }
        let Location::Package { name, version, .. } = &f.location else {
            continue;
        };
        let Some(eco) = f.ecosystem.as_deref() else {
            continue;
        };
        let purl = purl(eco, name, version);
        let (status, justification, note) = classify(f);
        let vulns: Vec<String> = if f.cve.is_empty() {
            vec![f.rule_id.clone()]
        } else {
            f.cve.clone()
        };
        for vuln in vulns {
            let products = groups
                .entry(Key {
                    vuln,
                    status,
                    justification,
                    note: note.clone(),
                })
                .or_default();
            if !products.contains(&purl) {
                products.push(purl.clone());
            }
        }
    }

    let statements: Vec<Value> = groups
        .into_iter()
        .map(|(k, products)| {
            let mut s = json!({
                "vulnerability": { "name": k.vuln },
                "products": products.iter().map(|p| json!({ "@id": p })).collect::<Vec<_>>(),
                "status": k.status,
            });
            match k.status {
                "not_affected" => {
                    s["justification"] = json!(
                        k.justification
                            .unwrap_or("vulnerable_code_not_in_execute_path")
                    );
                    s["impact_statement"] = json!(k.note);
                }
                "affected" => s["action_statement"] = json!(k.note),
                _ => s["status_notes"] = json!(k.note),
            }
            s
        })
        .collect();

    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("urn:reddog:vex:{}", report.scan_id),
        "author": author,
        "timestamp": report.finished_at.to_rfc3339(),
        "version": 1,
        "tooling": format!("reddog {}", report.version),
        "statements": statements,
    })
}

fn classify(f: &Finding) -> (&'static str, Option<&'static str>, String) {
    if let Some(FindingStatus::Suppressed { reason }) = &f.status {
        let r = reason.trim();
        if let Some(j) = JUSTIFICATIONS.iter().find(|j| r.starts_with(**j)) {
            let rest = r[j.len()..].trim_start_matches([':', ' ', '-']).trim();
            let note = if rest.is_empty() {
                "Suppressed in reddog with this justification."
            } else {
                rest
            };
            return ("not_affected", Some(j), note.to_string());
        }
        return (
            "under_investigation",
            None,
            format!("Suppressed in reddog: {r}"),
        );
    }
    if f.reachability.as_ref().map(|r| r.status) == Some(ReachabilityStatus::NotImported) {
        return (
            "not_affected",
            Some("vulnerable_code_not_in_execute_path"),
            "Direct dependency that no source file imports (reddog reachability).".into(),
        );
    }
    let note = if f.fixed_versions.is_empty() {
        f.remediation.clone().unwrap_or_else(|| {
            "No fixed version published; mitigate or replace the component.".into()
        })
    } else {
        format!("Upgrade to {}.", f.fixed_versions.join(" or "))
    };
    ("affected", None, note)
}

fn purl(eco: &str, name: &str, version: &str) -> String {
    // Package::purl needs a 'static ecosystem; the set of names in one report
    // is small, so leaking them for the life of this command is fine.
    let ecosystem: &'static str = Box::leak(eco.to_string().into_boxed_str());
    Package {
        ecosystem,
        name: name.to_string(),
        version: version.to_string(),
        source: String::new(),
        license: None,
        purl_qualifiers: None,
    }
    .purl()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Reachability, Severity};

    fn pkg(name: &str, ver: &str, eco: &str, cve: &str) -> Finding {
        let mut f = Finding::new(
            "deps",
            format!("osv-{cve}"),
            Category::Vulnerability,
            Severity::High,
            "t",
            Location::Package {
                name: name.into(),
                version: ver.into(),
                target: "Cargo.lock".into(),
            },
        );
        f.cve = vec![cve.into()];
        f.ecosystem = Some(eco.into());
        f
    }

    fn report(findings: Vec<Finding>) -> Report {
        let now = chrono::Utc::now();
        Report {
            tool: "reddog".into(),
            version: "0.0.0".into(),
            scan_id: "s1".into(),
            mode: "code".into(),
            started_at: now,
            finished_at: now,
            targets: vec![],
            runs: vec![],
            summary: Default::default(),
            findings,
            gate: None,
            upgrades: vec![],
            license_obligations: None,
        }
    }

    #[test]
    fn statuses_and_products() {
        let mut a = pkg("lodash", "4.17.15", "npm", "CVE-2020-8203");
        a.fixed_versions = vec!["4.17.19".into()];
        let mut b = pkg("lodash", "4.17.15", "npm", "CVE-2020-8203");
        b.location = Location::Package {
            name: "lodash".into(),
            version: "4.17.15".into(),
            target: "web/package-lock.json".into(),
        };
        b.fixed_versions = vec!["4.17.19".into()];
        let mut c = pkg("requests", "2.0.0", "PyPI", "CVE-2018-18074");
        c.reachability = Some(Reachability {
            status: ReachabilityStatus::NotImported,
            evidence: vec![],
            call_path: None,
        });
        let mut d = pkg("openssl", "0.10.0", "crates.io", "CVE-2023-0001");
        d.status = Some(FindingStatus::Suppressed {
            reason: "vulnerable_code_not_present: we never call the affected API".into(),
        });
        let mut e = pkg("serde", "1.0.0", "crates.io", "CVE-2023-0002");
        e.status = Some(FindingStatus::Suppressed {
            reason: "accepted risk".into(),
        });
        let mut dup = pkg("x", "1", "npm", "CVE-1");
        dup.duplicate_of = Some("abc".into());

        let v = build(&report(vec![a, b, c, d, e, dup]), "me");
        assert_eq!(v["@context"], "https://openvex.dev/ns/v0.2.0");
        let st = v["statements"].as_array().unwrap();
        assert_eq!(st.len(), 4, "{v:#}");
        let by = |cve: &str| {
            st.iter()
                .find(|s| s["vulnerability"]["name"] == cve)
                .unwrap()
        };

        let l = by("CVE-2020-8203");
        assert_eq!(l["status"], "affected");
        assert_eq!(l["products"].as_array().unwrap().len(), 1);
        assert_eq!(l["products"][0]["@id"], "pkg:npm/lodash@4.17.15");
        assert_eq!(l["action_statement"], "Upgrade to 4.17.19.");

        let r = by("CVE-2018-18074");
        assert_eq!(r["status"], "not_affected");
        assert_eq!(r["justification"], "vulnerable_code_not_in_execute_path");

        let o = by("CVE-2023-0001");
        assert_eq!(o["justification"], "vulnerable_code_not_present");
        assert_eq!(o["impact_statement"], "we never call the affected API");

        assert_eq!(by("CVE-2023-0002")["status"], "under_investigation");
    }
}
