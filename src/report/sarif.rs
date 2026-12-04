//! SARIF 2.1.0 output for GitHub code scanning, Azure DevOps and DefectDojo.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::model::{FindingStatus, Location, Report, Severity};

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub maps `security-severity` (0-10) to its own severity labels.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

pub fn build(report: &Report) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for f in &report.findings {
        let rule_id = format!("{}/{}", f.scanner, f.rule_id);
        rules.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "help": { "text": f.remediation.clone().unwrap_or_default() },
                "helpUri": f.references.first(),
                "properties": {
                    "security-severity": security_severity(f.severity),
                    "tags": ["security", format!("{:?}", f.category).to_lowercase()],
                }
            })
        });

        let location = match &f.location {
            Location::File { path, line } => {
                let mut region = json!({});
                if let Some(l) = line {
                    region = json!({ "startLine": l });
                }
                json!({ "physicalLocation": {
                    "artifactLocation": { "uri": path.replace('\\', "/") },
                    "region": region
                }})
            }
            Location::Package { target, .. } => json!({ "physicalLocation": {
                "artifactLocation": { "uri": target.replace('\\', "/") }
            }}),
            Location::Network { .. } => json!({
                "logicalLocations": [{ "name": f.location.to_string(), "kind": "resource" }]
            }),
        };

        let mut result = json!({
            "ruleId": rule_id,
            "level": level(f.severity),
            "message": { "text": if f.description.is_empty() { f.title.clone() } else { format!("{}: {}", f.title, f.description) } },
            "locations": [location],
            "partialFingerprints": { "reddog/v1": f.fingerprint },
            "properties": { "severity": f.severity, "scanner": f.scanner, "cve": f.cve,
                "priority": f.triage.as_ref().map(|t| t.priority.as_str()),
                "duplicateOf": f.duplicate_of },
        });
        match &f.status {
            Some(FindingStatus::Suppressed { reason }) => {
                result["suppressions"] = json!([{ "kind": "external", "justification": reason }]);
            }
            Some(FindingStatus::Baseline) => {
                result["baselineState"] = json!("unchanged");
            }
            None => {}
        }
        results.push(result);
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "reddog",
                "version": report.version,
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "automationDetails": { "id": format!("reddog/{}/{}", report.mode, report.scan_id) },
            "results": results,
        }]
    })
}
