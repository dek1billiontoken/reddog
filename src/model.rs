use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL_DESC: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    /// Maps the severity vocabularies used by Trivy, Semgrep, Nuclei and SARIF.
    pub fn parse_loose(raw: &str) -> Severity {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" | "error" => Severity::High,
            "medium" | "moderate" | "warning" => Severity::Medium,
            "low" | "note" => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// CVSS v3 qualitative rating.
    pub fn from_cvss(score: f32) -> Severity {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s > 0.0 => Severity::Low,
            _ => Severity::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ordering for fixes: `Now` needs attention in this sprint, `Soon` in the
/// next, `Track` only when it surfaces again.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Now,
    Soon,
    Track,
}

impl Priority {
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Now => "now",
            Priority::Soon => "soon",
            Priority::Track => "track",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Triage {
    pub priority: Priority,
    pub actionable: bool,
    /// Signals behind the priority, e.g. `CISA KEV` or `EPSS 4%`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Vulnerability,
    Secret,
    Misconfiguration,
    CodeWeakness,
    ExposedService,
    Tls,
    License,
    Information,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Location {
    File {
        path: String,
        line: Option<u32>,
    },
    Network {
        host: String,
        port: Option<u16>,
        service: Option<String>,
    },
    Package {
        name: String,
        version: String,
        target: String,
    },
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Location::File {
                path,
                line: Some(l),
            } => write!(f, "{path}:{l}"),
            Location::File { path, line: None } => f.write_str(path),
            Location::Network {
                host,
                port: Some(p),
                ..
            } => write!(f, "{host}:{p}"),
            Location::Network { host, .. } => f.write_str(host),
            Location::Package {
                name,
                version,
                target,
            } => write!(f, "{target} ({name}@{version})"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identity used for baselines and suppressions. Must not depend on
    /// volatile data such as line numbers or scan time.
    pub fingerprint: String,
    pub scanner: String,
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub location: Location,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Versions that fix a package advisory, as published by the advisory
    /// database. Feeds the per-component upgrade plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_versions: Vec<String>,
    /// Package ecosystem (OSV name) for package advisories. Not part of the
    /// fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<FindingStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploit: Option<ExploitIntel>,
    /// Fix order derived from exploitation signals and severity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    /// Fingerprint of the finding that represents the same issue. The
    /// duplicate is kept so baselines and suppressions stay stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
    /// Vulnerable functions the advisory names (Go, RustSec).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnerable_symbols: Vec<String>,
    /// Whether the scanned code uses the vulnerable package or symbols.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Reachability>,
    /// Verdict of `reddog ai-review` (an LLM reading the code around the
    /// finding). Advisory: only a high-confidence false positive lowers
    /// priority, and the finding is never removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<AiReview>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiVerdict {
    TruePositive,
    FalsePositive,
    Uncertain,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiConfidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiReview {
    pub verdict: AiVerdict,
    pub confidence: AiConfidence,
    pub rationale: String,
    /// Model that produced the verdict.
    pub model: String,
    /// With `--provider both`: each model's own verdict. The fields above
    /// are then the consensus (agreement keeps the verdict at the lower
    /// confidence; disagreement is `uncertain`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opinions: Vec<AiReview>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityStatus {
    /// Source references a vulnerable symbol.
    Referenced,
    /// The package is imported, but none of the named symbols appear.
    Imported,
    /// A direct dependency that no source file imports.
    NotImported,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Reachability {
    pub status: ReachabilityStatus,
    /// `file:line` of matching references (at most a few).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// For `referenced`: whether a name-based call graph links an entry
    /// point (main, exported API, module code, handler) to a reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_path: Option<CallPath>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallPath {
    pub reached: bool,
    /// `file:function` from the entry point to the referencing function,
    /// then the vulnerable symbol. Empty when not reached.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

/// Real-world exploitation signals for the finding's CVEs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExploitIntel {
    /// Listed in CISA Known Exploited Vulnerabilities.
    pub kev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_date_added: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_due_date: Option<String>,
    #[serde(default)]
    pub ransomware: bool,
    /// FIRST EPSS probability of exploitation in the next 30 days (0-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum FindingStatus {
    Suppressed { reason: String },
    Baseline,
}

impl Finding {
    pub fn new(
        scanner: &str,
        rule_id: impl Into<String>,
        category: Category,
        severity: Severity,
        title: impl Into<String>,
        location: Location,
    ) -> Self {
        let rule_id = rule_id.into();
        let fingerprint = fingerprint(&[scanner, &rule_id, &stable_location_key(&location)]);
        Finding {
            fingerprint,
            scanner: scanner.to_string(),
            rule_id,
            category,
            severity,
            title: title.into(),
            description: String::new(),
            location,
            cve: Vec::new(),
            references: Vec::new(),
            remediation: None,
            fixed_versions: Vec::new(),
            ecosystem: None,
            status: None,
            exploit: None,
            triage: None,
            duplicate_of: None,
            vulnerable_symbols: Vec::new(),
            reachability: None,
            ai_review: None,
        }
    }

    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = d.into();
        self
    }

    pub fn remediation(mut self, r: impl Into<String>) -> Self {
        let r = r.into();
        if !r.trim().is_empty() {
            self.remediation = Some(r);
        }
        self
    }

    pub fn ecosystem(mut self, ecosystem: &str) -> Self {
        self.ecosystem = Some(ecosystem.to_string());
        self
    }

    pub fn fixed_versions(mut self, versions: Vec<String>) -> Self {
        self.fixed_versions = versions;
        self
    }

    pub fn references<I, S>(mut self, refs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.references.extend(refs.into_iter().map(Into::into));
        self.references.dedup();
        self
    }

    pub fn cves<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.cve.extend(ids.into_iter().map(Into::into));
        self.cve.dedup();
        self
    }

    /// Adds extra identity material, e.g. a hash of a matched secret so the
    /// fingerprint survives the secret moving to another line.
    pub fn fingerprint_with(mut self, extra: &str) -> Self {
        self.fingerprint = fingerprint(&[&self.fingerprint, extra]);
        self
    }

    pub fn is_active(&self) -> bool {
        self.status.is_none()
    }
}

/// Line numbers shift with unrelated edits, so they are excluded from identity.
fn stable_location_key(loc: &Location) -> String {
    match loc {
        Location::File { path, .. } => format!("file:{}", path.replace('\\', "/")),
        Location::Network { host, port, .. } => format!("net:{host}:{}", port.unwrap_or(0)),
        Location::Package {
            name,
            version,
            target,
        } => format!("pkg:{target}:{name}:{version}"),
    }
}

pub fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())[..32].to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum RunStatus {
    Completed,
    /// Some targets were scanned; others failed (e.g. one SSH host unreachable).
    Partial {
        errors: Vec<String>,
    },
    Skipped {
        reason: String,
    },
    Failed {
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerRun {
    pub scanner: String,
    pub engine: String,
    pub status: RunStatus,
    pub duration_ms: u128,
    pub findings: usize,
    /// Files produced besides findings, e.g. SBOM documents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gate {
    pub fail_on: Option<Severity>,
    pub fail_on_kev: bool,
    pub failed: bool,
    pub scanner_failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub scan_id: String,
    pub mode: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub targets: Vec<String>,
    pub runs: Vec<ScannerRun>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
    /// Per-component upgrade plan derived from package advisories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upgrades: Vec<crate::report::upgrade::UpgradeAdvice>,
    /// License obligations per component, from the `license` scanner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_obligations: Option<crate::scanners::code::obligations::ObligationsReport>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub total: usize,
    pub active: usize,
    pub suppressed: usize,
    pub baseline: usize,
    /// Active findings that do not duplicate another finding.
    #[serde(default)]
    pub unique_active: usize,
    /// Active findings collapsed into another finding.
    #[serde(default)]
    pub duplicates: usize,
    /// Active findings with a `now` or `soon` priority.
    #[serde(default)]
    pub actionable: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_priority: BTreeMap<Priority, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_origin: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<Severity, usize>,
}

/// Returns `"external"` for third-party engine adapters and `"native"` for RedDog's own Rust engines.
pub fn scanner_origin(scanner: &str) -> &'static str {
    if matches!(
        scanner,
        "semgrep" | "trivy" | "gitleaks" | "nmap" | "nuclei"
    ) {
        "external"
    } else {
        "native"
    }
}

impl Summary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = Summary {
            total: findings.len(),
            ..Default::default()
        };
        for sev in Severity::ALL_DESC {
            s.by_severity.insert(sev, 0);
        }
        for f in findings {
            match &f.status {
                None => {
                    s.active += 1;
                    if f.duplicate_of.is_none() {
                        s.unique_active += 1;
                    } else {
                        s.duplicates += 1;
                    }
                    if let Some(triage) = &f.triage {
                        *s.by_priority.entry(triage.priority).or_default() += 1;
                        if triage.actionable {
                            s.actionable += 1;
                        }
                    }
                    *s.by_severity.entry(f.severity).or_default() += 1;
                    *s.by_origin
                        .entry(scanner_origin(&f.scanner).to_string())
                        .or_default() += 1;
                }
                Some(FindingStatus::Suppressed { .. }) => s.suppressed += 1,
                Some(FindingStatus::Baseline) => s.baseline += 1,
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_ignores_line_numbers() {
        let a = Finding::new(
            "x",
            "r",
            Category::Secret,
            Severity::High,
            "t",
            Location::File {
                path: "a\\b.rs".into(),
                line: Some(3),
            },
        );
        let b = Finding::new(
            "x",
            "r",
            Category::Secret,
            Severity::High,
            "t",
            Location::File {
                path: "a/b.rs".into(),
                line: Some(90),
            },
        );
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_ne!(a.fingerprint, b.clone().fingerprint_with("k").fingerprint);
    }

    #[test]
    fn severity_mapping() {
        assert_eq!(Severity::parse_loose("ERROR"), Severity::High);
        assert_eq!(Severity::parse_loose("moderate"), Severity::Medium);
        assert_eq!(Severity::parse_loose("UNKNOWN"), Severity::Info);
        assert_eq!(Severity::from_cvss(9.8), Severity::Critical);
        assert_eq!(Severity::from_cvss(5.3), Severity::Medium);
        assert!(Severity::Critical > Severity::High);
    }
}
