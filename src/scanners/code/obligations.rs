//! License obligations per component and a third-party notices file, the
//! attribution/legal report that commercial SCA tools generate from the
//! bill of materials. Obligations are summarized by license family; they
//! are a checklist for review, not legal advice.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::inventory::Package;
use super::license::{LicenseRisk, classify};
use super::walk;
use crate::config::DistributionModel;
use crate::model::{Category, Finding, Location, Severity};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComponentObligations {
    pub component: String,
    pub version: String,
    pub ecosystem: String,
    pub purl: String,
    /// Declared license expression, or None when no license was found.
    pub license: Option<String>,
    pub risk: String,
    pub obligations: Vec<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LicenseConflict {
    pub rule_id: String,
    pub severity: String,
    pub summary: String,
    pub components: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExtractedNotice {
    pub path: String,
    pub copyrights: Vec<String>,
    pub text_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ObligationsReport {
    #[serde(default)]
    pub distribution: String,
    pub components: Vec<ComponentObligations>,
    /// Component count per risk class.
    pub by_risk: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<LicenseConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_notices: Vec<ExtractedNotice>,
}

const ATTRIBUTION: &str =
    "Keep the copyright notice and license text with any distribution (source or binary).";
const APACHE_NOTICE: &str =
    "Apache-2.0: pass on the component's NOTICE file and mark files you modified.";
const FILE_COPYLEFT: &str = "File-level copyleft: publish source of modified files of this \
     component under the same license when distributing.";
const LGPL: &str = "LGPL: allow users to replace or relink the library (dynamic linking or \
     object files) and provide the library's source.";
const GPL: &str = "GPL: distributing a work that includes this component requires releasing \
     the combined work's source under the GPL.";
const NETWORK: &str = "Network copyleft or commercial restriction (AGPL/SSPL/BUSL/Commons \
     Clause): offering the software as a service can require releasing source or a commercial \
     license; get legal approval before use.";
const UNKNOWN: &str = "License not recognized or not declared: identify the license before \
     distribution.";

/// Obligations implied by a declared license expression. `OR` choices take
/// the least restrictive operand (as `classify` does), so the obligations
/// assume the licensee picks that option.
pub fn obligations_for(expr: Option<&str>) -> (LicenseRisk, Vec<&'static str>) {
    let Some(expr) = expr.filter(|e| !e.trim().is_empty()) else {
        return (LicenseRisk::Unknown, vec![UNKNOWN]);
    };
    let risk = classify(expr);
    let lower = expr.to_ascii_lowercase();
    let mut out = Vec::new();
    match risk {
        LicenseRisk::Unencumbered => {}
        LicenseRisk::Notice => {
            out.push(ATTRIBUTION);
            if lower.contains("apache") {
                out.push(APACHE_NOTICE);
            }
        }
        LicenseRisk::Reciprocal => out.extend([ATTRIBUTION, FILE_COPYLEFT]),
        LicenseRisk::Restricted => {
            out.push(ATTRIBUTION);
            let only_lgpl = lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| w.ends_with("gpl"))
                .all(|w| w == "lgpl");
            out.push(if only_lgpl { LGPL } else { GPL });
        }
        LicenseRisk::Forbidden => out.extend([ATTRIBUTION, NETWORK]),
        LicenseRisk::Unknown => out.push(UNKNOWN),
    }
    (risk, out)
}

/// One entry per component (name, version, ecosystem); evidence paths merge.
pub fn build(packages: &[Package]) -> ObligationsReport {
    let mut merged: BTreeMap<(String, String, String), ComponentObligations> = BTreeMap::new();
    for p in packages {
        let key = (p.ecosystem.to_string(), p.name.clone(), p.version.clone());
        let entry = merged.entry(key).or_insert_with(|| {
            let (risk, obligations) = obligations_for(p.license.as_deref());
            ComponentObligations {
                component: p.name.clone(),
                version: p.version.clone(),
                ecosystem: p.ecosystem.to_string(),
                purl: p.purl(),
                license: p.license.clone(),
                risk: risk.as_str().to_string(),
                obligations: obligations.into_iter().map(String::from).collect(),
                sources: Vec::new(),
            }
        });
        if entry.license.is_none() && p.license.is_some() {
            let (risk, obligations) = obligations_for(p.license.as_deref());
            entry.license = p.license.clone();
            entry.risk = risk.as_str().to_string();
            entry.obligations = obligations.into_iter().map(String::from).collect();
        }
        if !entry.sources.contains(&p.source) {
            entry.sources.push(p.source.clone());
        }
    }
    let components: Vec<_> = merged.into_values().collect();
    let mut by_risk = BTreeMap::new();
    for c in &components {
        *by_risk.entry(c.risk.clone()).or_insert(0) += 1;
    }
    ObligationsReport {
        distribution: DistributionModel::Unspecified.as_str().to_string(),
        components,
        by_risk,
        conflicts: Vec::new(),
        local_notices: Vec::new(),
    }
}

/// Build a full legal-review obligations report including license conflict
/// analysis for the target distribution model and local LICENSE/NOTICE texts.
pub fn build_full(
    packages: &[Package],
    distribution: DistributionModel,
    roots: &[PathBuf],
    include_ignored: bool,
) -> ObligationsReport {
    let mut report = build(packages);
    report.distribution = distribution.as_str().to_string();
    report.conflicts = detect_conflicts(packages, distribution);
    report.local_notices = extract_local_notices(roots, include_ignored);
    report
}

/// True when EVERY `OR` branch of a license expression satisfies `pred`.
/// This prevents false conflicts on dual-licensed components like `MIT OR GPL-2.0-only`.
fn all_or_branches_match(expr: &str, pred: impl Fn(&str) -> bool) -> bool {
    let branches: Vec<&str> = expr
        .split(" OR ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    !branches.is_empty() && branches.iter().all(|b| pred(&b.to_ascii_lowercase()))
}

fn is_gpl2_only(b: &str) -> bool {
    !b.contains("lgpl")
        && !b.contains("agpl")
        && (b.contains("gpl-2.0-only") || b == "gpl-2.0" || b == "gplv2")
}

fn is_gpl3_only(b: &str) -> bool {
    !b.contains("lgpl")
        && !b.contains("agpl")
        && (b.contains("gpl-3.0-only") || b == "gpl-3.0" || b == "gplv3")
}

fn is_apache2(b: &str) -> bool {
    b.contains("apache-2.0") || b.contains("apache 2.0")
}

fn is_cddl(b: &str) -> bool {
    b.contains("cddl-1.0") || b.contains("cddl-1.1") || b == "cddl"
}

fn is_any_gpl(b: &str) -> bool {
    b.contains("gpl") && !b.contains("lgpl")
}

fn is_lgpl_only(b: &str) -> bool {
    b.contains("lgpl")
}

fn is_network_copyleft(b: &str) -> bool {
    b.contains("agpl")
        || b.contains("sspl")
        || b.contains("busl")
        || b.contains("commons-clause")
        || b.contains("commons clause")
}

/// Evaluate pairwise license incompatibilities and distribution-model conflicts.
pub fn detect_conflicts(
    packages: &[Package],
    distribution: DistributionModel,
) -> Vec<LicenseConflict> {
    let mut gpl2_only = BTreeSet::new();
    let mut gpl3_only = BTreeSet::new();
    let mut apache2 = BTreeSet::new();
    let mut cddl = BTreeSet::new();
    let mut any_gpl = BTreeSet::new();
    let mut lgpl = BTreeSet::new();
    let mut network = BTreeSet::new();

    for p in packages {
        let Some(expr) = p
            .license
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let label = format!("{}@{} ({expr})", p.name, p.version);
        if all_or_branches_match(expr, is_gpl2_only) {
            gpl2_only.insert(label.clone());
        }
        if all_or_branches_match(expr, is_gpl3_only) {
            gpl3_only.insert(label.clone());
        }
        if all_or_branches_match(expr, is_apache2) {
            apache2.insert(label.clone());
        }
        if all_or_branches_match(expr, is_cddl) {
            cddl.insert(label.clone());
        }
        if all_or_branches_match(expr, is_any_gpl) {
            any_gpl.insert(label.clone());
        }
        if all_or_branches_match(expr, is_lgpl_only) {
            lgpl.insert(label.clone());
        }
        if all_or_branches_match(expr, is_network_copyleft) {
            network.insert(label);
        }
    }

    let mut out = Vec::new();
    if !gpl2_only.is_empty() && !apache2.is_empty() {
        let mut comps: Vec<String> = gpl2_only.iter().chain(&apache2).take(12).cloned().collect();
        comps.sort();
        out.push(LicenseConflict {
            rule_id: "LIC-CONFLICT-GPL2-APACHE2".into(),
            severity: "high".into(),
            summary: "License incompatibility: GPL-2.0-only combined with Apache-2.0".into(),
            components: comps,
            rationale: "The FSF considers Apache-2.0 incompatible with GPL-2.0-only due to patent termination and indemnification terms. Upgrade the GPL component to GPL-2.0-or-later/GPL-3.0 or replace one side.".into(),
        });
    }
    if !gpl2_only.is_empty() && !gpl3_only.is_empty() {
        let mut comps: Vec<String> = gpl2_only
            .iter()
            .chain(&gpl3_only)
            .take(12)
            .cloned()
            .collect();
        comps.sort();
        out.push(LicenseConflict {
            rule_id: "LIC-CONFLICT-GPL2-GPL3".into(),
            severity: "high".into(),
            summary: "License incompatibility: GPL-2.0-only combined with GPL-3.0-only".into(),
            components: comps,
            rationale: "GPL-2.0-only and GPL-3.0-only cannot be legally combined into a single distributed work.".into(),
        });
    }
    if !cddl.is_empty() && !any_gpl.is_empty() {
        let mut comps: Vec<String> = cddl.iter().chain(&any_gpl).take(12).cloned().collect();
        comps.sort();
        out.push(LicenseConflict {
            rule_id: "LIC-CONFLICT-CDDL-GPL".into(),
            severity: "high".into(),
            summary: "License incompatibility: CDDL combined with GPL".into(),
            components: comps,
            rationale: "CDDL is incompatible with GPLv2 and GPLv3 for combined works; isolate the components into separate processes or replace one.".into(),
        });
    }

    match distribution {
        DistributionModel::Saas => {
            if !network.is_empty() {
                out.push(LicenseConflict {
                    rule_id: "LIC-DIST-SAAS-NETWORK".into(),
                    severity: "high".into(),
                    summary: "SaaS distribution conflicts with network-copyleft / commercial-restriction licenses".into(),
                    components: network.into_iter().take(12).collect(),
                    rationale: "Offering software over a network triggers AGPL source-disclosure obligations or violates SSPL/BUSL/Commons-Clause restrictions.".into(),
                });
            }
        }
        DistributionModel::Binary | DistributionModel::Embedded => {
            let mut copyleft: BTreeSet<String> = any_gpl;
            copyleft.extend(network);
            if !copyleft.is_empty() {
                out.push(LicenseConflict {
                    rule_id: "LIC-DIST-BINARY-COPYLEFT".into(),
                    severity: "high".into(),
                    summary: format!(
                        "{} distribution includes strong copyleft components",
                        distribution.as_str()
                    ),
                    components: copyleft.into_iter().take(12).collect(),
                    rationale: "Distributing binaries or firmware containing GPL/AGPL components requires publishing the combined work's source under compatible terms.".into(),
                });
            }
            if distribution == DistributionModel::Embedded && !lgpl.is_empty() {
                out.push(LicenseConflict {
                    rule_id: "LIC-DIST-EMBEDDED-LGPL".into(),
                    severity: "medium".into(),
                    summary: "Embedded distribution includes LGPL components requiring user relinking".into(),
                    components: lgpl.into_iter().take(12).collect(),
                    rationale: "LGPL in embedded/firmware devices requires providing object files or dynamic linking so end users can replace the LGPL library.".into(),
                });
            }
        }
        DistributionModel::Internal | DistributionModel::Unspecified => {}
    }
    out
}

/// Convert license conflicts into standard `Finding`s for reports and CI gates.
pub fn conflict_findings(conflicts: &[LicenseConflict]) -> Vec<Finding> {
    conflicts
        .iter()
        .map(|c| {
            let sev = Severity::parse_loose(&c.severity);
            Finding::new(
                "license",
                c.rule_id.clone(),
                Category::License,
                sev,
                c.summary.clone(),
                Location::File {
                    path: "license-obligations.json".into(),
                    line: None,
                },
            )
            .description(format!(
                "{}\n\nComponents involved:\n- {}",
                c.rationale,
                c.components.join("\n- ")
            ))
            .remediation("Review with legal counsel, isolate incompatible components, or replace with permissively licensed alternatives.")
        })
        .collect()
}

/// Extract copyright lines and text excerpts from local LICENSE / COPYING / NOTICE files.
pub fn extract_local_notices(roots: &[PathBuf], include_ignored: bool) -> Vec<ExtractedNotice> {
    const MAX_FILES: usize = 200;
    const MAX_BYTES: u64 = 64 * 1024;
    let mut out = Vec::new();
    for root in roots {
        for path in walk::files(root, include_ignored) {
            if out.len() >= MAX_FILES {
                return out;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let upper = name.to_ascii_uppercase();
            if !(upper.starts_with("LICENSE")
                || upper.starts_with("LICENCE")
                || upper.starts_with("COPYING")
                || upper.starts_with("NOTICE"))
            {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.len() == 0 || meta.len() > MAX_BYTES {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let copyrights: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| {
                    let low = l.to_ascii_lowercase();
                    low.starts_with("copyright ")
                        || low.starts_with("copyright (c)")
                        || low.starts_with("copyright ©")
                        || low.starts_with("(c) ")
                        || low.starts_with("© ")
                })
                .take(10)
                .map(String::from)
                .collect();
            let excerpt: String = text.trim().chars().take(1200).collect();
            if !excerpt.is_empty() {
                out.push(ExtractedNotice {
                    path: walk::display(root, &path),
                    copyrights,
                    text_excerpt: excerpt,
                });
            }
        }
    }
    out
}

/// Markdown third-party notices grouped by license expression.
pub fn notices_markdown(report: &ObligationsReport, project: &str) -> String {
    let mut groups: BTreeMap<&str, Vec<&ComponentObligations>> = BTreeMap::new();
    for c in &report.components {
        groups
            .entry(c.license.as_deref().unwrap_or("UNKNOWN"))
            .or_default()
            .push(c);
    }
    let mut md = format!(
        "# Third-party notices for {project}\n\nGenerated by reddog from declared dependency \
         licenses. Review before publishing: declared metadata can be incomplete, and full \
         license texts must be copied from each component.\n"
    );
    for (license, comps) in groups {
        md.push_str(&format!("\n## {license}\n\n"));
        for c in &comps {
            md.push_str(&format!("- {} {} (`{}`)\n", c.component, c.version, c.purl));
        }
        if let Some(first) = comps.first()
            && !first.obligations.is_empty()
        {
            md.push_str("\nObligations:\n\n");
            for o in &first.obligations {
                md.push_str(&format!("- {o}\n"));
            }
        }
    }
    if !report.conflicts.is_empty() {
        md.push_str("\n## License Conflicts & Distribution Warnings\n\n");
        for c in &report.conflicts {
            md.push_str(&format!(
                "### [{}] {} (`{}`)\n\n{}\n\n",
                c.severity.to_uppercase(),
                c.summary,
                c.rule_id,
                c.rationale
            ));
            for comp in &c.components {
                md.push_str(&format!("- {comp}\n"));
            }
            md.push('\n');
        }
    }
    if !report.local_notices.is_empty() {
        md.push_str("\n## Discovered Copyright & License Notices\n");
        for n in &report.local_notices {
            md.push_str(&format!("\n### `{}`\n\n", n.path));
            if !n.copyrights.is_empty() {
                for cr in &n.copyrights {
                    md.push_str(&format!("- {cr}\n"));
                }
                md.push('\n');
            }
            md.push_str("```text\n");
            md.push_str(&n.text_excerpt);
            md.push_str("\n```\n");
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::code::inventory::pkg;

    fn lic(name: &str, license: Option<&str>) -> Package {
        let mut p = pkg("npm", name, "1.0.0", "package-lock.json");
        p.license = license.map(String::from);
        p
    }

    #[test]
    fn obligations_by_family() {
        assert_eq!(obligations_for(Some("MIT")).1, vec![ATTRIBUTION]);
        assert_eq!(
            obligations_for(Some("Apache-2.0")).1,
            vec![ATTRIBUTION, APACHE_NOTICE]
        );
        assert_eq!(
            obligations_for(Some("LGPL-2.1-only")).1,
            vec![ATTRIBUTION, LGPL]
        );
        assert_eq!(
            obligations_for(Some("GPL-2.0-only AND LGPL-2.1-only")).1,
            vec![ATTRIBUTION, GPL]
        );
        assert_eq!(
            obligations_for(Some("MPL-2.0")).1,
            vec![ATTRIBUTION, FILE_COPYLEFT]
        );
        assert_eq!(
            obligations_for(Some("AGPL-3.0-only")).1,
            vec![ATTRIBUTION, NETWORK]
        );
        assert_eq!(
            obligations_for(Some("GPL-3.0-only OR MIT")).1,
            vec![ATTRIBUTION]
        );
        assert!(obligations_for(Some("CC0-1.0")).1.is_empty());
        assert_eq!(obligations_for(None).1, vec![UNKNOWN]);
    }

    #[test]
    fn build_merges_and_counts_and_renders_notices() {
        let mut dup = lic("left-pad", Some("MIT"));
        dup.source = "web/package-lock.json".into();
        let r = build(&[
            lic("left-pad", None),
            dup,
            lic("gpl-thing", Some("GPL-3.0-only")),
        ]);
        assert_eq!(r.components.len(), 2);
        let lp = r
            .components
            .iter()
            .find(|c| c.component == "left-pad")
            .unwrap();
        assert_eq!(lp.license.as_deref(), Some("MIT"));
        assert_eq!(lp.sources.len(), 2);
        assert_eq!(r.by_risk.get("notice"), Some(&1));
        assert_eq!(r.by_risk.get("restricted"), Some(&1));
        let md = notices_markdown(&r, "demo");
        assert!(md.contains("## MIT\n\n- left-pad 1.0.0"));
        assert!(md.contains(GPL));
    }

    #[test]
    fn detects_gpl2_apache2_conflict_and_ignores_dual_or_mit() {
        let conflicts = detect_conflicts(
            &[
                lic("gpl-lib", Some("GPL-2.0-only")),
                lic("apache-lib", Some("Apache-2.0")),
            ],
            DistributionModel::Unspecified,
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.rule_id == "LIC-CONFLICT-GPL2-APACHE2")
        );

        // Dual-licensed MIT OR GPL-2.0-only should not trigger a conflict.
        let dual = detect_conflicts(
            &[
                lic("dual-lib", Some("MIT OR GPL-2.0-only")),
                lic("apache-lib", Some("Apache-2.0")),
            ],
            DistributionModel::Binary,
        );
        assert!(dual.is_empty(), "unexpected conflicts: {dual:?}");
    }

    #[test]
    fn detects_distribution_specific_conflicts() {
        let saas = detect_conflicts(
            &[lic("agpl-db", Some("AGPL-3.0-only"))],
            DistributionModel::Saas,
        );
        assert!(saas.iter().any(|c| c.rule_id == "LIC-DIST-SAAS-NETWORK"));

        let embedded = detect_conflicts(
            &[lic("lgpl-codec", Some("LGPL-2.1-only"))],
            DistributionModel::Embedded,
        );
        assert!(
            embedded
                .iter()
                .any(|c| c.rule_id == "LIC-DIST-EMBEDDED-LGPL")
        );

        let internal = detect_conflicts(
            &[lic("agpl-db", Some("AGPL-3.0-only"))],
            DistributionModel::Internal,
        );
        assert!(internal.is_empty());
    }
}
