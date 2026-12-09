//! Optional `reddog.toml` policy file. CLI flags take precedence over it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::NaiveDate;
use serde::Deserialize;

use crate::model::{Finding, FindingStatus, Report, Severity};
use crate::scanners::ScannerId;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub ssh: Vec<String>,
    /// Container images to scan in code/all mode.
    #[serde(default)]
    pub container_images: Vec<String>,
    pub ports: Option<String>,
    pub fail_on: Option<Severity>,
    #[serde(default)]
    pub skip: Vec<ScannerId>,
    #[serde(default)]
    pub semgrep_config: Vec<String>,
    /// Guardrail for automation: when set, every network target must fall
    /// inside one of these CIDRs. Also read from REDDOG_ALLOWED_NETWORKS.
    #[serde(default)]
    pub allowed_networks: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub images: Images,
    #[serde(default)]
    pub license: LicensePolicy,
    #[serde(default)]
    pub suppress: Vec<Suppression>,
    /// Third-party scanner engines (Semgrep, Trivy, Gitleaks, nmap, Nuclei).
    /// Enabled by default; set `false` to run only the built-in Rust scanners.
    #[serde(default)]
    pub external: Option<bool>,
    /// Never call vulnerability-intelligence APIs (OSV, KEV, EPSS).
    #[serde(default)]
    pub offline: bool,
    /// OSV API base URL, e.g. an internal mirror. HTTPS only.
    pub osv_url: Option<String>,
    /// OSV export bucket for `intel sync --osv-ecosystem`. HTTPS only.
    pub osv_bulk_url: Option<String>,
    /// CISA KEV feed URL, e.g. an internal mirror. HTTPS only.
    pub kev_url: Option<String>,
    /// FIRST EPSS API URL, e.g. an internal mirror. HTTPS only.
    pub epss_url: Option<String>,
    /// Directory holding offline vulnerability intelligence (kev.json, epss.csv/json, osv/).
    pub intel_dir: Option<PathBuf>,
    /// Pre-synced Trivy cache directory for offline external scans.
    pub trivy_cache_dir: Option<PathBuf>,
    /// Local Nuclei templates directory or file for offline external scans.
    pub nuclei_templates: Option<PathBuf>,
}

/// Pinned scanner images. Override to use an internal registry mirror.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Images {
    pub trivy: String,
    pub semgrep: String,
    pub gitleaks: String,
    pub nmap: String,
    pub nuclei: String,
}

impl Default for Images {
    fn default() -> Self {
        Images {
            trivy: "aquasec/trivy:0.76.2".into(),
            semgrep: "semgrep/semgrep:1.187.0".into(),
            gitleaks: "zricethezav/gitleaks:v8.30.1".into(),
            nmap: "instrumentisto/nmap:7.98".into(),
            nuclei: "projectdiscovery/nuclei:v3.11.1".into(),
        }
    }
}

/// Open-source license compliance policy, applied to the built-in license
/// scanner and to Trivy license results when external engines are enabled.
/// Names are SPDX identifiers matched case-insensitively by prefix, so
/// `GPL-3.0` covers `GPL-3.0-only` and `GPL-3.0-or-later` (but not `LGPL-3.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionModel {
    #[default]
    Unspecified,
    /// Internal use only (never distributed or exposed as a network service to third parties).
    Internal,
    /// Hosted / SaaS service accessed over a network by external users.
    Saas,
    /// Distributed binary, installer, container image or SDK.
    Binary,
    /// Embedded / firmware / hardware device distribution.
    Embedded,
}

impl DistributionModel {
    pub fn as_str(&self) -> &'static str {
        match self {
            DistributionModel::Unspecified => "unspecified",
            DistributionModel::Internal => "internal",
            DistributionModel::Saas => "saas",
            DistributionModel::Binary => "binary",
            DistributionModel::Embedded => "embedded",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LicensePolicy {
    /// Always reported as high, regardless of risk classification.
    pub deny: Vec<String>,
    /// Never reported (approved licenses).
    pub allow: Vec<String>,
    /// Report other licenses whose risk-derived severity is at least this.
    /// Built-in: forbidden=high, restricted=medium, reciprocal=low, notice=info.
    /// Trivy: forbidden=critical, restricted=high, reciprocal=medium, notice=low.
    pub min_severity: Severity,
    /// How this software is distributed; enables context-aware license conflict detection.
    pub distribution: DistributionModel,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        LicensePolicy {
            deny: Vec::new(),
            allow: Vec::new(),
            min_severity: Severity::Medium,
            distribution: DistributionModel::Unspecified,
        }
    }
}

impl LicensePolicy {
    fn listed(list: &[String], name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        list.iter().any(|p| n.starts_with(&p.to_ascii_lowercase()))
    }

    /// Returns the severity to report and the reason, or None to ignore.
    pub fn evaluate(&self, name: &str, classified: Severity) -> Option<(Severity, String)> {
        if Self::listed(&self.deny, name) {
            return Some((
                Severity::High,
                format!("{name} is on the license deny list."),
            ));
        }
        if Self::listed(&self.allow, name) {
            return None;
        }
        (classified >= self.min_severity).then(|| {
            (
                classified,
                format!("{name} is classified as {classified} risk by its license category."),
            )
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    pub fingerprint: Option<String>,
    pub rule_id: Option<String>,
    /// Prefix match against the finding location (path or host).
    pub location: Option<String>,
    pub reason: String,
    /// Suppressions must be re-reviewed; expired ones stop applying.
    pub expires: Option<NaiveDate>,
}

impl Suppression {
    fn matches(&self, f: &Finding) -> bool {
        if self.fingerprint.is_none() && self.rule_id.is_none() && self.location.is_none() {
            return false;
        }
        let loc = f.location.to_string().replace('\\', "/");
        self.fingerprint
            .as_ref()
            .is_none_or(|fp| *fp == f.fingerprint)
            && self.rule_id.as_ref().is_none_or(|r| *r == f.rule_id)
            && self
                .location
                .as_ref()
                .is_none_or(|p| loc.starts_with(&p.replace('\\', "/")))
    }
}

pub fn load(path: &Path) -> Result<Config> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

/// Marks suppressed and baseline findings. Returns warnings for the operator.
pub fn apply_policy(
    findings: &mut [Finding],
    suppressions: &[Suppression],
    baseline: Option<&Report>,
    today: NaiveDate,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut active = Vec::new();
    for s in suppressions {
        match s.expires {
            Some(d) if d < today => warnings.push(format!(
                "suppression expired on {d} and no longer applies: {}",
                s.reason
            )),
            _ => active.push(s),
        }
    }
    let known: HashSet<&str> = baseline
        .map(|b| b.findings.iter().map(|f| f.fingerprint.as_str()).collect())
        .unwrap_or_default();

    for f in findings.iter_mut() {
        if let Some(s) = active.iter().find(|s| s.matches(f)) {
            f.status = Some(FindingStatus::Suppressed {
                reason: s.reason.clone(),
            });
        } else if known.contains(f.fingerprint.as_str()) {
            f.status = Some(FindingStatus::Baseline);
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Location};

    fn finding(path: &str) -> Finding {
        Finding::new(
            "secrets",
            "aws-access-key",
            Category::Secret,
            Severity::High,
            "t",
            Location::File {
                path: path.into(),
                line: Some(1),
            },
        )
    }

    #[test]
    fn suppression_respects_expiry_and_location() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 3).unwrap();
        let sup = vec![
            Suppression {
                fingerprint: None,
                rule_id: Some("aws-access-key".into()),
                location: Some("tests/".into()),
                reason: "fixture".into(),
                expires: Some(NaiveDate::from_ymd_opt(2027, 1, 1).unwrap()),
            },
            Suppression {
                fingerprint: None,
                rule_id: Some("aws-access-key".into()),
                location: None,
                reason: "old".into(),
                expires: Some(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap()),
            },
        ];
        let mut fs = vec![finding("tests\\a.txt"), finding("src/a.rs")];
        let warnings = apply_policy(&mut fs, &sup, None, today);
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            fs[0].status,
            Some(FindingStatus::Suppressed { .. })
        ));
        assert!(fs[1].is_active());
    }

    #[test]
    fn shipped_config_files_parse() {
        for raw in [
            include_str!("../reddog.example.toml"),
            include_str!("../reddog.toml"),
        ] {
            let cfg: Config = toml::from_str(raw).expect("config parses");
            assert!(!cfg.suppress.is_empty());
        }
    }

    #[test]
    fn license_policy_precedence() {
        let p = LicensePolicy {
            deny: vec!["AGPL-3.0".into(), "GPL-3.0".into()],
            allow: vec!["LGPL".into()],
            min_severity: Severity::Medium,
            ..LicensePolicy::default()
        };
        assert_eq!(
            p.evaluate("AGPL-3.0-only", Severity::Low).unwrap().0,
            Severity::High
        );
        assert_eq!(
            p.evaluate("gpl-3.0-or-later", Severity::High).unwrap().0,
            Severity::High
        );
        assert!(p.evaluate("LGPL-3.0", Severity::Medium).is_none());
        assert!(p.evaluate("MIT", Severity::Low).is_none());
        assert_eq!(
            p.evaluate("MPL-2.0", Severity::Medium).unwrap().0,
            Severity::Medium
        );
    }

    #[test]
    fn empty_suppression_matches_nothing() {
        let s = Suppression {
            fingerprint: None,
            rule_id: None,
            location: None,
            reason: "x".into(),
            expires: None,
        };
        assert!(!s.matches(&finding("a")));
    }
}
