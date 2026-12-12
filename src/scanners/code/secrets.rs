//! Built-in secret detection. Always available; complements gitleaks, which
//! also covers git history.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use super::walk;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "secrets";

struct Rule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    re: Regex,
    /// Capture group holding the secret value (0 = whole match).
    group: usize,
    /// Minimum Shannon entropy of the value; filters placeholders.
    min_entropy: f64,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let r = |id, title, severity, pattern: &str, group, min_entropy| Rule {
        id,
        title,
        severity,
        re: Regex::new(pattern).expect("valid secret regex"),
        group,
        min_entropy,
    };
    vec![
        r(
            "private-key",
            "Private key material",
            Severity::Critical,
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
            0,
            0.0,
        ),
        r(
            "aws-access-key-id",
            "AWS access key ID",
            Severity::High,
            r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
            1,
            3.0,
        ),
        r(
            "github-token",
            "GitHub token",
            Severity::High,
            r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
            1,
            3.0,
        ),
        r(
            "gitlab-token",
            "GitLab personal access token",
            Severity::High,
            r"\b(glpat-[A-Za-z0-9_\-]{20,})\b",
            1,
            3.0,
        ),
        r(
            "slack-token",
            "Slack token",
            Severity::High,
            r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
            1,
            3.0,
        ),
        r(
            "google-api-key",
            "Google API key",
            Severity::High,
            r"\b(AIza[0-9A-Za-z_\-]{35})\b",
            1,
            3.0,
        ),
        r(
            "stripe-live-key",
            "Stripe live secret key",
            Severity::Critical,
            r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b",
            1,
            3.0,
        ),
        r(
            "jwt",
            "Hard-coded JSON Web Token",
            Severity::Medium,
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
            1,
            3.5,
        ),
        r(
            "connection-string-password",
            "Credential embedded in connection string",
            Severity::High,
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^:\s/@]+:([^@\s/]{4,})@",
            1,
            2.5,
        ),
        r(
            "hardcoded-jwt-secret",
            "Hard-coded JWT signing secret",
            Severity::High,
            r#"(?i)\b(?:[a-z0-9]+[_-])*jwt[_-]?(?:signing[_-]?)?(?:secret|key)\b["']?\s*(?::\s*[&'\w<>\[\]\s]{1,24}=\s*|[:=]\s*)["']([^"'\s]{6,})["']"#,
            1,
            2.0,
        ),
        r(
            "generic-credential-assignment",
            "Hard-coded credential assignment",
            Severity::Medium,
            // Optional prefix words cover names such as `DATABASE_PASSWORD`;
            // optional `: Type` covers typed declarations such as Rust `const X: &str = "..."`.
            r#"(?i)\b(?:[a-z0-9]+[_-])*(?:password|passwd|pwd|secret(?:[_-]?(?:access[_-]?)?key)?|api[_-]?(?:key|token)|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key)\b["']?\s*(?::\s*[&'\w<>\[\]\s]{1,24}=\s*|[:=]\s*)["']([^"'\s]{8,})["']"#,
            1,
            3.2,
        ),
        r(
            "dotenv-credential",
            "Credential in environment file",
            Severity::High,
            r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*([^\s#]{8,})\s*$",
            1,
            2.8,
        ),
    ]
});

const PLACEHOLDER_MARKERS: &[&str] = &[
    "example",
    "changeme",
    "change_me",
    "placeholder",
    "your_",
    "your-",
    "xxxx",
    "****",
    "${",
    "{{",
    "<",
    "process.env",
    "getenv",
    "env(",
    "dummy",
    "sample",
    "redacted",
    "todo",
];

pub fn scan(roots: &[PathBuf], include_ignored: bool) -> anyhow::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for root in roots {
        for path in walk::files(root, include_ignored) {
            if let Some(text) = walk::read_text(&path) {
                findings.extend(scan_text(
                    &walk::display(root, &path),
                    &text,
                    is_env_file(&path),
                ));
            }
        }
    }
    Ok(findings)
}

pub fn is_env_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase());
    name.is_some_and(|n| {
        (n == ".env" || n.starts_with(".env.") || n.ends_with(".env"))
            && !n.contains("example")
            && !n.contains("sample")
            && !n.contains("template")
    })
}

pub fn scan_text(path: &str, text: &str, env_file: bool) -> Vec<Finding> {
    scan_text_as(SCANNER, path, text, env_file)
}

/// Shared with the git-history scanner, which reports under its own name.
pub fn scan_text_as(scanner: &str, path: &str, text: &str, env_file: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in RULES.iter() {
        if rule.id == "dotenv-credential" && !env_file {
            continue;
        }
        for caps in rule.re.captures_iter(text) {
            let Some(m) = caps.get(rule.group) else {
                continue;
            };
            let value = m.as_str();
            if rule.min_entropy > 0.0
                && (looks_like_placeholder(value) || shannon_entropy(value) < rule.min_entropy)
            {
                continue;
            }
            let line = text[..m.start()].matches('\n').count() as u32 + 1;
            let secret_id = crate::model::fingerprint(&[value]);
            out.push((
                m.range(),
                Finding::new(
                    scanner,
                    rule.id,
                    Category::Secret,
                    rule.severity,
                    rule.title,
                    Location::File {
                        path: path.to_string(),
                        line: Some(line),
                    },
                )
                .description(format!("Matched value `{}`", mask(value)))
                .remediation(
                    "Revoke and rotate the credential, remove it from the source and git history, \
                     and load it from a secrets manager at runtime.",
                )
                .fingerprint_with(&secret_id),
            ));
        }
    }
    // When a provider-specific rule matched the same value, the generic
    // assignment rule would report that credential twice. Compare value spans,
    // not lines: another secret on the same line must still be reported.
    let specific: Vec<_> = out
        .iter()
        .filter(|(_, f)| f.rule_id != "generic-credential-assignment")
        .map(|(span, _)| span.clone())
        .collect();
    out.into_iter()
        .filter(|(span, f)| {
            f.rule_id != "generic-credential-assignment"
                || !specific
                    .iter()
                    .any(|s| s.start < span.end && span.start < s.end)
        })
        .map(|(_, f)| f)
        .collect()
}

fn looks_like_placeholder(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    if PLACEHOLDER_MARKERS.iter().any(|m| lower.contains(m))
        || v.chars().all(|c| c == v.chars().next().unwrap_or('x'))
    {
        return true;
    }
    // Treat bare placeholder words such as "password", "secret", "my_secret",
    // or "db-password" as placeholders, without hiding real passwords like
    // "SuperSecretDbPass!2024" or weak literals like "secret123".
    let word_only = lower
        .chars()
        .all(|c| c.is_ascii_alphabetic() || c == '_' || c == '-');
    word_only && (lower.contains("password") || lower.contains("secret"))
}

/// Never emit a secret in full: reports end up in CI logs and ticket systems.
pub fn mask(v: &str) -> String {
    let visible: String = v.chars().take(4).collect();
    format!("{visible}…[{} chars]", v.chars().count())
}

pub fn shannon_entropy(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len as f64;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_real_looking_secrets_and_masks_them() {
        let text = concat!(
            "const k = \"AKIAZ7Q3LMNB2XK4WP9R\";\n",
            "DATABASE_URL=postgresql://app:Xk9#mQ2vLp@db:5432/app\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "api_key = \"q8Zr4nV2xT7mK1pW9sYb\"\n",
        );
        let f = scan_text("src/app.ts", text, false);
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"aws-access-key-id"), "{ids:?}");
        assert!(ids.contains(&"connection-string-password"), "{ids:?}");
        assert!(ids.contains(&"private-key"), "{ids:?}");
        assert!(ids.contains(&"generic-credential-assignment"), "{ids:?}");
        for finding in &f {
            assert!(!finding.description.contains("q8Zr4nV2xT7mK1pW9sYb"));
            assert!(!finding.description.contains("Xk9#mQ2vLp"));
        }
        let aws = f.iter().find(|f| f.rule_id == "aws-access-key-id").unwrap();
        assert!(matches!(aws.location, Location::File { line: Some(1), .. }));
    }

    #[test]
    fn ignores_placeholders() {
        let text = concat!(
            "password = \"changeme123\"\n",
            "api_key: \"${API_KEY}\"\n",
            "url = postgresql://user:password@localhost/db\n",
            "token = \"xxxxxxxxxxxxxxxx\"\n",
        );
        assert!(scan_text("config.yml", text, false).is_empty());
    }

    #[test]
    fn prefixed_names_match_and_specific_rules_win() {
        // Split so repository secret scanners do not flag the test literal.
        let prefixed = concat!("DATABASE_PASSWORD = \"q8Zr4n", "V2xT7mK1pW9sYb\"\n");
        let ids: Vec<_> = scan_text("settings.py", prefixed, false)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ids, vec!["generic-credential-assignment"]);
        // A provider rule already reports this line; no generic duplicate.
        let token = concat!(
            "github_access_token = \"ghp_",
            "q8Zr4nV2xT7mK1pW9sYbL3cD6fG0hJ5kM8nP\"\n"
        );
        let generic_only = RULES
            .iter()
            .find(|r| r.id == "generic-credential-assignment")
            .unwrap();
        assert!(
            generic_only.re.is_match(token),
            "fixture must hit both rules"
        );
        let ids: Vec<_> = scan_text("deploy.js", token, false)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ids, vec!["github-token"]);
        // A different credential on the same line is still reported.
        let two = concat!(
            "cfg(token=\"ghp_",
            "q8Zr4nV2xT7mK1pW9sYbL3cD6fG0hJ5kM8nP\", db_password=\"Zq81mXv0",
            "Lr7NpT2wKs9d\")\n"
        );
        let mut ids: Vec<_> = scan_text("deploy.py", two, false)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["generic-credential-assignment", "github-token"]);
    }

    #[test]
    fn dotenv_rule_only_applies_to_env_files() {
        let text = "JWT_SECRET=Zq81mXv0Lr7NpT2wKs9d\n";
        assert!(scan_text("notes.txt", text, false).is_empty());
        assert_eq!(scan_text(".env", text, true).len(), 1);
        assert!(is_env_file(Path::new("deploy/.env.prod")));
        assert!(is_env_file(Path::new(".env.bak")));
        assert!(!is_env_file(Path::new(".env.example")));
    }

    #[test]
    fn detects_rust_typed_const_secrets_and_weak_jwt_secrets() {
        let rs = concat!(
            "pub const JWT_",
            "SECRET: &str = \"sec",
            "ret123\";\n",
            "pub const API_",
            "TOKEN: &str = \"fake_stripe_testbed_4242DEADBEEFcafe0001\";\n",
            "pub const DB_",
            "PASSWORD: &str = \"SuperSec",
            "retDbPass!2024\";\n",
        );
        let findings = scan_text("src/config.rs", rs, false);
        let ids: Vec<_> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "hardcoded-jwt-secret",
                "generic-credential-assignment",
                "generic-credential-assignment",
            ],
            "{ids:?}"
        );

        let env_bak = concat!(
            "JWT_",
            "SECRET=sec",
            "ret123\n",
            "DATABASE_URL=postgres://app:SuperSec",
            "retDbPass!2024@db:5432/app\n",
        );
        let env_findings = scan_text(".env.bak", env_bak, true);
        let env_ids: Vec<_> = env_findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(env_ids.contains(&"dotenv-credential"), "{env_ids:?}");
        assert!(
            env_ids.contains(&"connection-string-password"),
            "{env_ids:?}"
        );

        // Word-only placeholders and documented AWS example keys stay ignored.
        let safe = concat!(
            "pub const JWT_",
            "SECRET: &str = \"jwt_secret\";\n",
            "pub const DB_",
            "PASSWORD: &str = \"my_password\";\n",
            "pub const AWS_ACCESS_KEY_ID: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
        );
        assert!(scan_text("src/config.rs", safe, false).is_empty());
    }
}
