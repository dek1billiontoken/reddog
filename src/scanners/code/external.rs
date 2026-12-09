//! Adapters for Semgrep (SAST), Trivy (dependencies + IaC) and Gitleaks
//! (secrets including git history). Each parser is a pure function so it can
//! be tested against recorded tool output.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::config::LicensePolicy;
use crate::model::{Category, Finding, Location, Severity};

// ---------------------------------------------------------------- Semgrep

#[derive(Deserialize)]
struct SemgrepOut {
    #[serde(default)]
    results: Vec<SemgrepResult>,
}

#[derive(Deserialize)]
struct SemgrepResult {
    check_id: String,
    path: String,
    start: SemgrepPos,
    extra: SemgrepExtra,
}

#[derive(Deserialize)]
struct SemgrepPos {
    line: u32,
}

#[derive(Deserialize)]
struct SemgrepExtra {
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    metadata: serde_json::Value,
}

pub fn parse_semgrep(json: &str, strip_prefix: &str) -> Result<Vec<Finding>> {
    let out: SemgrepOut = serde_json::from_str(json).context("parsing semgrep JSON")?;
    Ok(out
        .results
        .into_iter()
        .map(|r| {
            let meta = &r.extra.metadata;
            // Semgrep marks impact separately from rule severity when available.
            let severity = meta
                .get("impact")
                .and_then(|v| v.as_str())
                .map(Severity::parse_loose)
                .unwrap_or_else(|| Severity::parse_loose(&r.extra.severity));
            let refs = string_list(meta.get("references"));
            let cwe = string_list(meta.get("cwe"));
            let title = r
                .check_id
                .rsplit('.')
                .next()
                .unwrap_or(&r.check_id)
                .to_string();
            let mut description = r.extra.message.trim().to_string();
            if !cwe.is_empty() {
                description.push_str(&format!("\n\n{}", cwe.join(", ")));
            }
            Finding::new(
                "semgrep",
                &r.check_id,
                Category::CodeWeakness,
                severity,
                title,
                Location::File {
                    path: relative(&r.path, strip_prefix),
                    line: Some(r.start.line),
                },
            )
            .description(description)
            .references(refs)
        })
        .collect())
}

fn string_list(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn relative(path: &str, prefix: &str) -> String {
    let p = path.replace('\\', "/");
    let prefix = prefix.replace('\\', "/");
    p.strip_prefix(&prefix)
        .map(|s| s.trim_start_matches('/').to_string())
        .unwrap_or(p)
}

// ---------------------------------------------------------------- Trivy

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyOut {
    #[serde(default)]
    results: Vec<TrivyResult>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyResult {
    target: String,
    #[serde(default)]
    vulnerabilities: Vec<TrivyVuln>,
    #[serde(default)]
    misconfigurations: Vec<TrivyMisconf>,
    #[serde(default)]
    secrets: Vec<TrivySecret>,
    #[serde(default)]
    licenses: Vec<TrivyLicense>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivySecret {
    #[serde(rename = "RuleID", default)]
    rule_id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    start_line: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyLicense {
    #[serde(default)]
    severity: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    pkg_name: String,
    #[serde(default)]
    file_path: String,
    name: String,
    #[serde(default)]
    link: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyVuln {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    pkg_name: String,
    #[serde(default)]
    installed_version: String,
    #[serde(default)]
    fixed_version: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "PrimaryURL", default)]
    primary_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyMisconf {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    resolution: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    status: String,
    #[serde(rename = "PrimaryURL", default)]
    primary_url: String,
    #[serde(default)]
    cause_metadata: Option<TrivyCause>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyCause {
    #[serde(default)]
    start_line: Option<u32>,
}

/// `scanner` distinguishes `trivy-fs`, `trivy-image` and the credentialed
/// `ssh-audit` use. License results are only evaluated when a policy is given.
pub fn parse_trivy(
    json: &str,
    scanner: &str,
    target_prefix: &str,
    license_policy: Option<&LicensePolicy>,
) -> Result<Vec<Finding>> {
    let out: TrivyOut = serde_json::from_str(json).context("parsing trivy JSON")?;
    let mut findings = Vec::new();
    for res in out.results {
        let target = format!("{target_prefix}{}", res.target);
        for v in res.vulnerabilities {
            let fix = if v.fixed_version.is_empty() {
                "No fixed version published yet; mitigate or accept the risk explicitly.".into()
            } else {
                format!("Upgrade {} to {} or later.", v.pkg_name, v.fixed_version)
            };
            let title = if v.title.is_empty() {
                format!("{} in {}", v.vulnerability_id, v.pkg_name)
            } else {
                format!("{}: {}", v.vulnerability_id, v.title)
            };
            let is_cve = v.vulnerability_id.starts_with("CVE-");
            findings.push(
                Finding::new(
                    scanner,
                    &v.vulnerability_id,
                    Category::Vulnerability,
                    Severity::parse_loose(&v.severity),
                    title,
                    Location::Package {
                        name: v.pkg_name.clone(),
                        version: v.installed_version.clone(),
                        target: target.clone(),
                    },
                )
                .description(v.description)
                .remediation(fix)
                .cves(is_cve.then(|| v.vulnerability_id.clone()))
                .references((!v.primary_url.is_empty()).then_some(v.primary_url)),
            );
        }
        for m in res.misconfigurations {
            if !m.status.is_empty() && m.status != "FAIL" {
                continue;
            }
            findings.push(
                Finding::new(
                    scanner,
                    &m.id,
                    Category::Misconfiguration,
                    Severity::parse_loose(&m.severity),
                    m.title,
                    Location::File {
                        path: target.clone(),
                        line: m.cause_metadata.and_then(|c| c.start_line),
                    },
                )
                .description(m.message)
                .remediation(m.resolution)
                .references((!m.primary_url.is_empty()).then_some(m.primary_url)),
            );
        }
        for s in res.secrets {
            // Trivy already masks the match; reddog never copies it into the report.
            findings.push(
                Finding::new(
                    scanner,
                    format!("secret:{}", s.rule_id),
                    Category::Secret,
                    Severity::parse_loose(&s.severity),
                    format!("Secret in artifact: {}", s.title),
                    Location::File {
                        path: target.clone(),
                        line: s.start_line,
                    },
                )
                .remediation("Rotate the credential and rebuild the artifact without it."),
            );
        }
        if let Some(policy) = license_policy {
            for l in res.licenses {
                let Some((severity, why)) =
                    policy.evaluate(&l.name, Severity::parse_loose(&l.severity))
                else {
                    continue;
                };
                let pkg = if l.pkg_name.is_empty() {
                    "(license file)".to_string()
                } else {
                    l.pkg_name.clone()
                };
                let path = if l.file_path.is_empty() {
                    target.clone()
                } else {
                    format!("{target_prefix}{}", l.file_path)
                };
                findings.push(
                    Finding::new(
                        scanner,
                        format!("license:{}", l.name),
                        Category::License,
                        severity,
                        format!("{} license ({}) in {pkg}", l.name, l.category),
                        Location::Package {
                            name: pkg,
                            version: String::new(),
                            target: path,
                        },
                    )
                    .description(why)
                    .remediation(
                        "Confirm the license obligations with legal, replace the component, or record \
                         an approved exception in reddog.toml.",
                    )
                    .references((!l.link.is_empty()).then_some(l.link)),
                );
            }
        }
    }
    Ok(findings)
}

// ---------------------------------------------------------------- Gitleaks

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GitleaksLeak {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(default)]
    description: String,
    file: String,
    #[serde(default)]
    start_line: u32,
    #[serde(default)]
    commit: String,
    /// Matched text; reddog runs gitleaks with `--redact`, so the secret
    /// itself reads `REDACTED`. Only ever hashed, never emitted.
    #[serde(default, rename = "Match")]
    matched: String,
    /// Shannon entropy of the secret: separates different values behind the
    /// same redacted match without revealing them.
    #[serde(default)]
    entropy: f64,
}

pub fn parse_gitleaks(json: &str, strip_prefix: &str) -> Result<Vec<Finding>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let leaks: Vec<GitleaksLeak> = serde_json::from_str(json).context("parsing gitleaks JSON")?;
    Ok(leaks
        .into_iter()
        .map(|l| {
            let mut description = l.description.clone();
            if !l.commit.is_empty() {
                let short: String = l.commit.chars().take(12).collect();
                description.push_str(&format!(" (commit {short}; present in git history)"));
            }
            Finding::new(
                "gitleaks",
                &l.rule_id,
                Category::Secret,
                Severity::High,
                format!("Secret detected: {}", l.rule_id),
                Location::File {
                    path: relative(&l.file, strip_prefix),
                    line: (l.start_line > 0).then_some(l.start_line),
                },
            )
            .description(description)
            .remediation(
                "Rotate the credential. If it is in git history, rewriting history is not \
                 enough on its own: treat the secret as compromised.",
            )
            // gitleaks' own Fingerprint is `commit:file:rule:line`; it changes
            // whenever lines move or a commit touches the file, which breaks
            // baselines and suppressions. Key on the redacted match plus the
            // secret's entropy, so two values assigned to the same name stay
            // distinct.
            .fingerprint_with(&format!(
                "{}|{:.6}",
                if l.matched.is_empty() {
                    &l.commit
                } else {
                    &l.matched
                },
                l.entropy
            ))
        })
        .collect())
}

pub fn is_git_repo(path: &Path) -> bool {
    path.ancestors().any(|p| p.join(".git").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semgrep_parse() {
        let json = r#"{"results":[{"check_id":"python.lang.security.audit.eval-detected",
          "path":"/reddog/in0/app/main.py","start":{"line":12,"col":1},"end":{"line":12,"col":9},
          "extra":{"message":"Detected eval","severity":"WARNING",
          "metadata":{"cwe":["CWE-95: Eval Injection"],"references":["https://x"],"impact":"HIGH"}}}],"errors":[]}"#;
        let f = parse_semgrep(json, "/reddog/in0").unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].title, "eval-detected");
        assert_eq!(
            f[0].location,
            Location::File {
                path: "app/main.py".into(),
                line: Some(12)
            }
        );
    }

    #[test]
    fn trivy_parse_vuln_and_misconfig() {
        let json = r#"{"SchemaVersion":2,"Results":[
          {"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2024-1234","PkgName":"lodash","InstalledVersion":"4.17.20",
             "FixedVersion":"4.17.21","Severity":"HIGH","Title":"Prototype pollution","PrimaryURL":"https://avd"}]},
          {"Target":"Dockerfile","Class":"config","Misconfigurations":[
            {"ID":"DS002","Title":"Image user should not be root","Message":"Specify USER","Resolution":"Add USER",
             "Severity":"HIGH","Status":"FAIL","CauseMetadata":{"StartLine":3}},
            {"ID":"DS001","Title":"ok","Severity":"LOW","Status":"PASS"}]}]}"#;
        let f = parse_trivy(json, "trivy-fs", "", None).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].cve, vec!["CVE-2024-1234"]);
        assert_eq!(
            f[0].remediation.as_deref(),
            Some("Upgrade lodash to 4.17.21 or later.")
        );
        assert_eq!(f[1].category, Category::Misconfiguration);
    }

    #[test]
    fn trivy_licenses_follow_policy_and_secrets_are_parsed() {
        let json = r#"{"Results":[
          {"Target":"app:1.0 (debian 12)","Class":"os-pkgs","Secrets":[
            {"RuleID":"aws-access-key-id","Category":"AWS","Severity":"CRITICAL","Title":"AWS Access Key ID","StartLine":4,"Match":"AKIA****"}]},
          {"Target":"OS Packages","Class":"license","Licenses":[
            {"Severity":"HIGH","Category":"restricted","PkgName":"readline","FilePath":"","Name":"GPL-3.0-only","Confidence":1,"Link":""},
            {"Severity":"LOW","Category":"notice","PkgName":"zlib","FilePath":"","Name":"Zlib","Confidence":1,"Link":""},
            {"Severity":"MEDIUM","Category":"reciprocal","PkgName":"libfoo","FilePath":"","Name":"MPL-2.0","Confidence":1,"Link":""},
            {"Severity":"LOW","Category":"notice","PkgName":"evil","FilePath":"","Name":"AGPL-3.0-or-later","Confidence":1,"Link":""}]}]}"#;
        let policy = LicensePolicy {
            deny: vec!["AGPL".into()],
            allow: vec!["MPL-2.0".into()],
            min_severity: Severity::Medium,
            ..LicensePolicy::default()
        };
        let f = parse_trivy(json, "trivy-image", "app:1.0 ", Some(&policy)).unwrap();
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "secret:aws-access-key-id",
                "license:GPL-3.0-only",
                "license:AGPL-3.0-or-later"
            ]
        );
        assert!(!f[0].description.contains("AKIA"));
        assert_eq!(f[2].severity, Severity::High);
        assert_eq!(f[1].category, Category::License);
        // Without a policy, license results are ignored (e.g. ssh-audit).
        assert_eq!(parse_trivy(json, "ssh-audit", "", None).unwrap().len(), 1);
    }

    #[test]
    fn trivy_null_results() {
        assert!(
            parse_trivy(r#"{"SchemaVersion":2}"#, "trivy-fs", "", None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn gitleaks_parse() {
        let json = r#"[{"RuleID":"aws-access-token","Description":"AWS","File":"/reddog/in0/a.env",
          "StartLine":2,"Secret":"REDACTED","Commit":"abcdef1234567890","Fingerprint":"abc:a.env:aws:2"}]"#;
        let f = parse_gitleaks(json, "/reddog/in0").unwrap();
        assert_eq!(f[0].location.to_string(), "a.env:2");
        assert!(f[0].description.contains("abcdef123456"));
        assert!(parse_gitleaks("", "").unwrap().is_empty());
    }

    #[test]
    fn gitleaks_fingerprint_ignores_line_and_commit() {
        let leak = |line: u32, commit: &str, matched: &str, entropy: f64| {
            format!(
                r#"[{{"RuleID":"generic-api-key","File":"/reddog/in0/a.rs","StartLine":{line},
                  "Match":"{matched}","Secret":"REDACTED","Commit":"{commit}","Entropy":{entropy},
                  "Fingerprint":"{commit}:a.rs:generic-api-key:{line}"}}]"#
            )
        };
        let fp = |json: String| {
            parse_gitleaks(&json, "/reddog/in0").unwrap()[0]
                .fingerprint
                .clone()
        };
        let a = fp(leak(10, "aaaa", "API_TOKEN=REDACTED", 3.9));
        assert_eq!(a, fp(leak(42, "bbbb", "API_TOKEN=REDACTED", 3.9)));
        assert_ne!(a, fp(leak(10, "aaaa", "DB_TOKEN=REDACTED", 3.9)));
        // Same name, different value: still two findings.
        assert_ne!(a, fp(leak(12, "aaaa", "API_TOKEN=REDACTED", 4.2)));
    }
}
