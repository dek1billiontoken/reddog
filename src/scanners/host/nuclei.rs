//! Nuclei adapter (template-based vulnerability checks against discovered
//! web services and hosts).

use anyhow::Result;
use serde::Deserialize;

use crate::model::{Category, Finding, Location, Severity};

#[derive(Deserialize)]
struct NucleiHit {
    #[serde(rename = "template-id")]
    template_id: String,
    info: NucleiInfo,
    #[serde(default)]
    host: String,
    #[serde(rename = "matched-at", default)]
    matched_at: String,
}

#[derive(Deserialize)]
struct NucleiInfo {
    #[serde(default)]
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    reference: Option<serde_json::Value>,
    #[serde(default)]
    classification: Option<NucleiClass>,
}

#[derive(Deserialize)]
struct NucleiClass {
    #[serde(rename = "cve-id", default)]
    cve_id: Option<Vec<String>>,
}

/// Nuclei prints one JSON object per line; malformed lines are reported, not fatal.
pub fn parse_jsonl(out: &str) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let hit: NucleiHit = match serde_json::from_str(line) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("warning: nuclei: skipping unparsable line: {e}");
                continue;
            }
        };
        let refs: Vec<String> = match hit.info.reference {
            Some(serde_json::Value::Array(a)) => a
                .into_iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            Some(serde_json::Value::String(s)) => vec![s],
            _ => Vec::new(),
        };
        let cves: Vec<String> = hit
            .info
            .classification
            .and_then(|c| c.cve_id)
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let category = if cves.is_empty() {
            Category::Misconfiguration
        } else {
            Category::Vulnerability
        };
        let at = if hit.matched_at.is_empty() {
            hit.host.clone()
        } else {
            hit.matched_at.clone()
        };
        findings.push(
            Finding::new(
                "nuclei",
                &hit.template_id,
                category,
                Severity::parse_loose(&hit.info.severity),
                if hit.info.name.is_empty() {
                    hit.template_id.clone()
                } else {
                    hit.info.name.clone()
                },
                Location::Network {
                    host: at,
                    port: None,
                    service: None,
                },
            )
            .description(hit.info.description.unwrap_or_default().trim().to_string())
            .remediation(hit.info.remediation.unwrap_or_default())
            .references(refs)
            .cves(cves),
        );
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_jsonl() {
        let out = concat!(
            r#"{"template-id":"CVE-2021-41773","info":{"name":"Apache Path Traversal","severity":"critical","reference":["https://a"],"classification":{"cve-id":["cve-2021-41773"]}},"host":"http://10.0.0.1","matched-at":"http://10.0.0.1/cgi-bin/x"}"#,
            "\n[INF] noise\n",
            r#"{"template-id":"tech-detect","info":{"name":"Tech","severity":"info","reference":null},"host":"http://10.0.0.1"}"#,
            "\n"
        );
        let f = parse_jsonl(out).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].cve, vec!["CVE-2021-41773"]);
        assert_eq!(f[1].category, Category::Misconfiguration);
    }
}
