//! Terraform (HCL) misconfiguration checks for the `iac` scanner.
//!
//! Line-based like the other built-in IaC rules: each `resource "type" "name"`
//! block is tracked by brace depth so a rule can see which resource type a
//! line belongs to and whether the block as a whole opens a risky port.

use std::sync::LazyLock;

use regex::Regex;

use super::iac::make_finding;
use super::secrets;
use crate::model::{Finding, Severity};

/// Ports where an ingress rule open to the internet is high rather than medium.
const ADMIN_PORTS: &[u32] = &[22, 3389, 3306, 5432, 6379, 9200, 27017];

struct Block {
    rtype: String,
    start_line: u32,
    open_cidr_line: Option<u32>,
    from_port: Option<u32>,
    to_port: Option<u32>,
    ingress_depth: Option<i32>,
}

pub fn scan(path: &str, text: &str) -> Vec<Finding> {
    static RESOURCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:resource|data)\s+"([A-Za-z0-9_]+)"\s+"[^"]*"\s*\{"#)
            .expect("valid regex")
    });
    static PUBLIC_ACL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*acl\s*=\s*"(public-read|public-read-write|authenticated-read)""#)
            .expect("valid regex")
    });
    static OPEN_CIDR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:cidr_blocks|ipv6_cidr_blocks|cidr_ipv4|cidr_ipv6|source_ranges|source_address_prefix(?:es)?)\s*=\s*.*"(0\.0\.0\.0/0|::/0|\*|Internet)""#)
            .expect("valid regex")
    });
    static PORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(from_port|to_port|destination_port_range)\s*=\s*"?(\d+)"?"#)
            .expect("valid regex")
    });
    static INGRESS_OPEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*ingress\s*\{").expect("valid regex"));
    static PUBLICLY_ACCESSIBLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:publicly_accessible|public_network_access_enabled|associate_public_ip_address)\s*=\s*true\b")
            .expect("valid regex")
    });
    static UNENCRYPTED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:storage_encrypted|encrypted|enable_encryption|encryption_enabled)\s*=\s*false\b")
            .expect("valid regex")
    });
    static WILDCARD_ACTION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:"Action"\s*:\s*(?:\[\s*)?"\*"|^\s*actions\s*=\s*\[\s*"\*"\s*\])"#)
            .expect("valid regex")
    });
    static PUBLIC_MEMBER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""(allUsers|allAuthenticatedUsers)""#).expect("valid regex"));
    static HARDCODED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(password|master_password|admin_password|secret_key|access_key|client_secret|token)\s*=\s*"([^"$]{4,})""#)
            .expect("valid regex")
    });
    static HTTP_ONLY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:protocol\s*=\s*"HTTP"|viewer_protocol_policy\s*=\s*"allow-all"|https_only\s*=\s*false\b|enable_https_traffic_only\s*=\s*false\b)"#)
            .expect("valid regex")
    });
    static OLD_TLS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:min_tls_version|minimum_tls_version|ssl_policy|minimum_protocol_version)\s*=\s*"[^"]*(?:1_0|1\.0|1_1|1\.1|TLSv1"|TLS1_0|TLS1_1|2016-08)[^"]*""#)
            .expect("valid regex")
    });

    let mut findings = Vec::new();
    let mut depth: i32 = 0;
    let mut block: Option<Block> = None;

    let flush = |b: Block, findings: &mut Vec<Finding>, path: &str| {
        if let Some(line) = b.open_cidr_line {
            let port_hit = match (b.from_port, b.to_port) {
                (Some(f), Some(t)) => {
                    ADMIN_PORTS.iter().any(|p| (f..=t).contains(p)) || (f == 0 && t == 0)
                }
                (Some(f), None) | (None, Some(f)) => ADMIN_PORTS.contains(&f),
                (None, None) => false,
            };
            let (sev, extra) = if port_hit {
                (
                    Severity::High,
                    " including an administrative or database port",
                )
            } else {
                (Severity::Medium, "")
            };
            findings.push(make_finding(
                path,
                Some(line),
                "iac-tf-open-ingress",
                sev,
                "Network rule open to the whole internet",
                format!(
                    "`{}` allows traffic from 0.0.0.0/0 (or ::/0){extra}.",
                    b.rtype
                ),
                "Restrict the source to known address ranges, or put the service behind a load balancer or VPN.",
            ));
        }
        let _ = b.start_line;
    };

    for (idx, raw) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") || line.contains("reddog:ignore") {
            depth += brace_delta(line);
            continue;
        }

        if depth == 0
            && let Some(c) = RESOURCE.captures(line)
        {
            block = Some(Block {
                rtype: c[1].to_string(),
                start_line: line_no,
                open_cidr_line: None,
                from_port: None,
                to_port: None,
                ingress_depth: None,
            });
        }
        let rtype_owned = block.as_ref().map(|b| b.rtype.clone()).unwrap_or_default();
        let rtype = rtype_owned.as_str();

        if let Some(b) = block.as_mut() {
            if INGRESS_OPEN.is_match(line) {
                b.ingress_depth = Some(depth + 1);
            }
            let ingress_ctx = b.ingress_depth.is_some()
                || rtype.contains("ingress")
                || rtype.ends_with("firewall")
                || rtype.contains("network_security_rule")
                || (rtype.contains("security_group_rule") && !text_has_egress(text, b.start_line));
            if ingress_ctx && b.open_cidr_line.is_none() && OPEN_CIDR.is_match(line) {
                b.open_cidr_line = Some(line_no);
            }
            if let Some(c) = PORT.captures(line)
                && let Ok(p) = c[2].parse::<u32>()
            {
                match &c[1] {
                    "from_port" => b.from_port = Some(p),
                    "to_port" => b.to_port = Some(p),
                    _ => {
                        b.from_port = Some(p);
                        b.to_port = Some(p);
                    }
                }
            }
        }

        if let Some(c) = PUBLIC_ACL.captures(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-public-bucket-acl",
                Severity::High,
                "Storage bucket readable by anyone",
                format!("Canned ACL `{}` makes objects public.", &c[1]),
                "Use `private` and grant access with bucket policies; enable S3 Block Public Access.",
            ));
        }
        if PUBLIC_MEMBER.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-public-iam-member",
                Severity::High,
                "IAM binding grants access to all users",
                "`allUsers` / `allAuthenticatedUsers` makes the resource public.",
                "Bind specific service accounts, users or groups.",
            ));
        }
        if PUBLICLY_ACCESSIBLE.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-public-endpoint",
                Severity::High,
                "Resource reachable from the internet",
                format!("`{}` is configured with a public endpoint or address.", or_unknown(rtype)),
                "Keep databases and internal services on private networks; expose them through a controlled proxy.",
            ));
        }
        if UNENCRYPTED.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-unencrypted",
                Severity::Medium,
                "Encryption at rest disabled",
                format!("`{}` explicitly disables encryption.", or_unknown(rtype)),
                "Set encryption to true (with a customer-managed key where required).",
            ));
        }
        if WILDCARD_ACTION.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-iam-wildcard",
                Severity::High,
                "IAM policy allows every action",
                "A policy statement grants `*` actions, i.e. full administrative access.",
                "List only the actions the workload needs (least privilege).",
            ));
        }
        if let Some(c) = HARDCODED_SECRET.captures(line) {
            let v = &c[2];
            if !v.starts_with("var.") && !v.eq_ignore_ascii_case("changeme") {
                findings.push(make_finding(
                    path,
                    Some(line_no),
                    "iac-tf-hardcoded-secret",
                    Severity::High,
                    "Hard-coded secret in Terraform",
                    format!("`{}` is set to a literal value ({}).", &c[1], secrets::mask(v)),
                    "Pass it as a sensitive variable or read it from a secrets manager; rotate the exposed value.",
                ));
            }
        }
        if HTTP_ONLY.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-plain-http",
                Severity::Medium,
                "Traffic allowed over plain HTTP",
                format!("`{}` accepts unencrypted HTTP.", or_unknown(rtype)),
                "Redirect HTTP to HTTPS and require TLS.",
            ));
        }
        if OLD_TLS.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_no),
                "iac-tf-old-tls",
                Severity::Medium,
                "Outdated TLS version allowed",
                "TLS 1.0/1.1 are deprecated and have known weaknesses.",
                "Require TLS 1.2 or newer.",
            ));
        }

        depth += brace_delta(line);
        if let Some(b) = block.as_mut()
            && b.ingress_depth.is_some_and(|d| depth < d)
        {
            b.ingress_depth = None;
        }
        if depth <= 0 {
            depth = 0;
            if let Some(b) = block.take() {
                flush(b, &mut findings, path);
            }
        }
    }
    if let Some(b) = block.take() {
        flush(b, &mut findings, path);
    }
    findings
}

fn or_unknown(s: &str) -> &str {
    if s.is_empty() { "resource" } else { s }
}

/// `aws_security_group_rule` with `type = "egress"` is not an ingress rule.
fn text_has_egress(text: &str, start_line: u32) -> bool {
    text.lines()
        .skip(start_line as usize)
        .take_while(|l| l.trim() != "}")
        .any(|l| {
            let t = l.trim().replace(' ', "");
            t == "type=\"egress\""
        })
}

/// Net `{` minus `}` outside string literals.
fn brace_delta(line: &str) -> i32 {
    let mut d = 0;
    let mut in_str = false;
    let mut prev = '\0';
    for ch in line.chars() {
        match ch {
            '"' if prev != '\\' => in_str = !in_str,
            '{' if !in_str => d += 1,
            '}' if !in_str => d -= 1,
            '#' if !in_str => break,
            _ => {}
        }
        prev = ch;
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> Vec<String> {
        let mut v: Vec<String> = scan("main.tf", text)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        v.sort();
        v
    }

    #[test]
    fn detects_insecure_terraform() {
        let tf = concat!(
            "resource \"aws_s3_bucket_acl\" \"b\" {\n",
            "  acl = \"public-read\"\n",
            "}\n",
            "resource \"aws_security_group\" \"ssh\" {\n",
            "  ingress {\n",
            "    from_port   = 22\n",
            "    to_port     = 22\n",
            "    cidr_blocks = [\"0.0.0.0/0\"]\n",
            "  }\n",
            "  egress {\n",
            "    cidr_blocks = [\"0.0.0.0/0\"]\n",
            "  }\n",
            "}\n",
            "resource \"aws_db_instance\" \"db\" {\n",
            "  publicly_accessible = true\n",
            "  storage_encrypted   = false\n",
            "  password            = \"Sup3rSecretPass\"\n",
            "}\n",
            "data \"aws_iam_policy_document\" \"admin\" {\n",
            "  statement {\n",
            "    actions   = [\"*\"]\n",
            "    resources = [\"*\"]\n",
            "  }\n",
            "}\n",
            "resource \"google_storage_bucket_iam_member\" \"pub\" {\n",
            "  member = \"allUsers\"\n",
            "}\n",
        );
        let found = scan("main.tf", tf);
        let got = ids(tf);
        for want in [
            "iac-tf-public-bucket-acl",
            "iac-tf-open-ingress",
            "iac-tf-public-endpoint",
            "iac-tf-unencrypted",
            "iac-tf-hardcoded-secret",
            "iac-tf-iam-wildcard",
            "iac-tf-public-iam-member",
        ] {
            assert!(got.iter().any(|g| g == want), "missing {want} in {got:?}");
        }
        // Only the ingress block counts, and port 22 makes it high.
        let ingress: Vec<_> = found
            .iter()
            .filter(|f| f.rule_id == "iac-tf-open-ingress")
            .collect();
        assert_eq!(ingress.len(), 1);
        assert_eq!(ingress[0].severity, Severity::High);
        // The secret is masked.
        let s = found
            .iter()
            .find(|f| f.rule_id == "iac-tf-hardcoded-secret")
            .unwrap();
        assert!(!s.description.contains("Sup3rSecretPass"));
    }

    #[test]
    fn clean_terraform_is_quiet() {
        let tf = concat!(
            "resource \"aws_s3_bucket_acl\" \"b\" {\n",
            "  acl = \"private\"\n",
            "}\n",
            "resource \"aws_security_group\" \"web\" {\n",
            "  ingress {\n",
            "    from_port   = 443\n",
            "    to_port     = 443\n",
            "    cidr_blocks = [\"10.0.0.0/8\"]\n",
            "  }\n",
            "}\n",
            "resource \"aws_db_instance\" \"db\" {\n",
            "  publicly_accessible = false\n",
            "  storage_encrypted   = true\n",
            "  password            = var.db_password\n",
            "}\n",
            "resource \"aws_security_group_rule\" \"out\" {\n",
            "  type        = \"egress\"\n",
            "  cidr_blocks = [\"0.0.0.0/0\"]\n",
            "}\n",
        );
        assert!(ids(tf).is_empty(), "{:?}", ids(tf));
    }

    #[test]
    fn https_port_open_to_world_is_medium() {
        let tf = concat!(
            "resource \"aws_security_group\" \"web\" {\n",
            "  ingress {\n",
            "    from_port   = 443\n",
            "    to_port     = 443\n",
            "    cidr_blocks = [\"0.0.0.0/0\"]\n",
            "  }\n",
            "}\n",
        );
        let f = scan("main.tf", tf);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
    }
}
