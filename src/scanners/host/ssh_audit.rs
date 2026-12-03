//! Credentialed host audit over SSH (key-based, non-interactive). Runs a
//! read-only POSIX shell script and parses its line protocol:
//! `REDDOG|<id>|<FAIL|INFO>|<severity>|<title>|<detail>`.

use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::Regex;

use crate::model::{Category, Finding, Location, Severity};

pub const SCRIPT: &str = include_str!("audit.sh");
const TRIVY_BEGIN: &str = "REDDOG-TRIVY-BEGIN";
const TRIVY_END: &str = "REDDOG-TRIVY-END";

static SSH_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Za-z0-9._][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?(?::\d{1,5})?$|^[A-Za-z0-9._-]+$")
        .expect("valid regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    /// `user@host` or an alias from ~/.ssh/config.
    pub destination: String,
    pub port: Option<u16>,
}

impl SshTarget {
    pub fn display(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.destination),
            None => self.destination.clone(),
        }
    }
}

/// The destination is passed to `ssh` as an argument, so a leading `-` would
/// be interpreted as an option (e.g. `-oProxyCommand=`). Reject anything odd.
pub fn parse_target(raw: &str) -> Result<SshTarget> {
    let raw = raw.trim();
    if raw.starts_with('-') || !SSH_TARGET.is_match(raw) {
        bail!("invalid SSH target `{raw}`: expected [user@]host[:port] or an ssh_config alias");
    }
    let (dest, port) = match raw.rsplit_once(':') {
        Some((d, p)) => (d.to_string(), Some(p.parse::<u16>()?)),
        None => (raw.to_string(), None),
    };
    Ok(SshTarget {
        destination: dest,
        port,
    })
}

pub fn ssh_args(t: &SshTarget) -> Vec<String> {
    let mut a: Vec<String> = [
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if let Some(p) = t.port {
        a.push("-p".into());
        a.push(p.to_string());
    }
    a.push("--".into());
    a.push(t.destination.clone());
    a.push("sh -s".into());
    a
}

/// Returns audit findings plus the optional embedded Trivy JSON document.
pub fn parse_output(host: &str, out: &str) -> (Vec<Finding>, Option<String>) {
    let mut findings = Vec::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("REDDOG|") else {
            continue;
        };
        let parts: Vec<&str> = rest.splitn(5, '|').collect();
        let [id, status, sev, title, detail] = parts[..] else {
            continue;
        };
        let (category, severity) = match status {
            "FAIL" => (Category::Misconfiguration, Severity::parse_loose(sev)),
            "INFO" => (Category::Information, Severity::Info),
            _ => continue,
        };
        findings.push(
            Finding::new(
                "ssh-audit",
                id,
                category,
                severity,
                title,
                Location::Network {
                    host: host.to_string(),
                    port: None,
                    service: Some("ssh-audit".into()),
                },
            )
            .description(detail.trim().to_string()),
        );
    }
    let trivy = out
        .split_once(TRIVY_BEGIN)
        .and_then(|(_, rest)| rest.split_once(TRIVY_END))
        .map(|(json, _)| json.trim().to_string())
        .filter(|j| j.starts_with('{'));
    (findings, trivy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_validation() {
        assert_eq!(
            parse_target("admin@10.0.0.1:2222").unwrap(),
            SshTarget {
                destination: "admin@10.0.0.1".into(),
                port: Some(2222)
            }
        );
        assert!(parse_target("r7").is_ok());
        assert!(parse_target("-oProxyCommand=calc").is_err());
        assert!(parse_target("a@b;id").is_err());
        let args = ssh_args(&parse_target("pts@srv").unwrap());
        assert_eq!(args[args.len() - 3], "--");
    }

    #[test]
    fn parses_line_protocol_and_trivy_block() {
        let out = "noise\nREDDOG|ssh-root-login|FAIL|high|Root login permitted|permitrootlogin yes\n\
REDDOG|os|INFO|info|Operating system|Ubuntu 24.04|kernel 6.8\nREDDOG|bad\n\
REDDOG-TRIVY-BEGIN\n{\"Results\":[]}\nREDDOG-TRIVY-END\n";
        let (f, trivy) = parse_output("srv", out);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[1].description, "Ubuntu 24.04|kernel 6.8");
        assert_eq!(trivy.as_deref(), Some("{\"Results\":[]}"));
    }

    #[test]
    fn script_is_posix_and_read_only() {
        assert!(SCRIPT.starts_with("#!/bin/sh"));
        for forbidden in [" rm ", "mkfs", "> /etc", "chmod ", "chown ", "useradd"] {
            assert!(!SCRIPT.contains(forbidden), "script contains `{forbidden}`");
        }
    }
}
