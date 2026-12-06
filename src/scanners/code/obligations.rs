//! License obligations per component and a third-party notices file, the
//! attribution/legal report that commercial SCA tools generate from the
//! bill of materials. Obligations are summarized by license family; they
//! are a checklist for review, not legal advice.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::inventory::Package;
use super::license::{LicenseRisk, classify};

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
pub struct ObligationsReport {
    pub components: Vec<ComponentObligations>,
    /// Component count per risk class.
    pub by_risk: BTreeMap<String, usize>,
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
        components,
        by_risk,
    }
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
}
