//! `reddog notify`: post a scan summary to Slack, Microsoft Teams or any
//! webhook. Sends titles, severities and locations (paths, packages, hosts)
//! of active findings, never source code; secret findings are already masked.
//! The webhook URL is a credential: read from `--webhook` or
//! `REDDOG_WEBHOOK_URL`, never printed.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};

use crate::intel::http::HttpClient;
use crate::model::{Finding, Report, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Slack incoming webhook (`text` + mrkdwn blocks).
    Slack,
    /// Microsoft Teams / Power Automate webhook (`text`).
    Teams,
    /// reddog's own JSON: summary plus the listed findings.
    Json,
}

#[derive(Debug, Args)]
pub struct NotifyArgs {
    /// Report to summarise.
    #[arg(long)]
    pub report: PathBuf,
    /// Only findings that are new compared with this earlier report.
    #[arg(long)]
    pub base: Option<PathBuf>,
    /// Webhook URL (HTTPS). Defaults to $REDDOG_WEBHOOK_URL.
    #[arg(long)]
    pub webhook: Option<String>,
    #[arg(long, value_enum, default_value = "slack")]
    pub format: Format,
    /// Lowest severity listed.
    #[arg(long, value_enum, default_value = "high")]
    pub min_severity: Severity,
    /// Most findings listed in the message.
    #[arg(long, default_value_t = 10)]
    pub limit: usize,
    /// Send even when nothing at or above --min-severity is active.
    #[arg(long)]
    pub always: bool,
    /// Print the payload to stdout instead of sending it.
    #[arg(long)]
    pub dry_run: bool,
}

/// Active, unique findings at or above `min`, most severe first.
pub fn select<'a>(report: &'a Report, base: Option<&Report>, min: Severity) -> Vec<&'a Finding> {
    let known: HashSet<&str> = base
        .map(|b| b.findings.iter().map(|f| f.fingerprint.as_str()).collect())
        .unwrap_or_default();
    let mut v: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.status.is_none() && f.duplicate_of.is_none() && f.severity >= min)
        .filter(|f| !known.contains(f.fingerprint.as_str()))
        .collect();
    v.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    v
}

fn sev_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

fn line(f: &Finding) -> String {
    let id = f.cve.first().cloned().unwrap_or_else(|| f.rule_id.clone());
    let kev = if f.exploit.as_ref().is_some_and(|e| e.kev) {
        " · KEV"
    } else {
        ""
    };
    format!(
        "[{}] {} ({id}{kev}) — {}",
        sev_label(f.severity),
        f.title,
        f.location
    )
}

pub fn payload(
    report: &Report,
    picked: &[&Finding],
    args_new_only: bool,
    format: Format,
    limit: usize,
) -> Value {
    let s = &report.summary;
    let count = |sev| s.by_severity.get(&sev).copied().unwrap_or(0);
    let gate = match &report.gate {
        Some(g) if g.failed => "gate FAILED",
        Some(_) => "gate passed",
        None => "no gate",
    };
    let scope = if args_new_only {
        "new findings"
    } else {
        "findings"
    };
    let headline = format!(
        "reddog {} scan {} — {} active (critical {}, high {}, medium {}), {gate}; {} {scope} listed",
        report.mode,
        report.scan_id,
        s.active,
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        picked.len().min(limit),
    );
    let lines: Vec<String> = picked.iter().take(limit).map(|f| line(f)).collect();
    let more = picked.len().saturating_sub(limit);
    let mut body = lines.join("\n");
    if more > 0 {
        body.push_str(&format!("\n…and {more} more"));
    }
    match format {
        Format::Slack => {
            let mut blocks = vec![
                json!({"type":"section","text":{"type":"mrkdwn","text": format!("*{headline}*")}}),
            ];
            if !body.is_empty() {
                blocks.push(json!({"type":"section","text":{"type":"mrkdwn","text": format!("```{}```", truncate(&body, 2900))}}));
            }
            json!({ "text": headline, "blocks": blocks })
        }
        Format::Teams => {
            json!({ "text": if body.is_empty() { headline } else { format!("**{headline}**\n\n{}", body.replace('\n', "\n\n")) } })
        }
        Format::Json => json!({
            "tool": "reddog",
            "scan_id": report.scan_id,
            "mode": report.mode,
            "summary": report.summary,
            "gate": report.gate,
            "headline": headline,
            "findings": picked.iter().take(limit).map(|f| json!({
                "severity": f.severity,
                "title": f.title,
                "rule_id": f.rule_id,
                "cve": f.cve,
                "location": f.location.to_string(),
                "fingerprint": f.fingerprint,
                "kev": f.exploit.as_ref().is_some_and(|e| e.kev),
            })).collect::<Vec<_>>(),
            "more": more,
        }),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max).collect();
    t.push('…');
    t
}

/// Exit code: 0 sent or nothing to send, error otherwise.
pub async fn run(args: &NotifyArgs) -> Result<()> {
    let report = crate::report::load(&args.report)?;
    let base = args.base.as_deref().map(crate::report::load).transpose()?;
    let picked = select(&report, base.as_ref(), args.min_severity);
    if picked.is_empty() && !args.always {
        eprintln!(
            "reddog notify: nothing at or above {:?} to report; not sent",
            args.min_severity
        );
        return Ok(());
    }
    let body = payload(&report, &picked, base.is_some(), args.format, args.limit);
    if args.dry_run {
        println!("{}", serde_json::to_string_pretty(&body)?);
        return Ok(());
    }
    let from_env = std::env::var("REDDOG_WEBHOOK_URL").ok();
    let Some(url) = args
        .webhook
        .as_deref()
        .or(from_env.as_deref())
        .filter(|u| !u.is_empty())
    else {
        bail!("no webhook: pass --webhook or set REDDOG_WEBHOOK_URL (or use --dry-run)");
    };
    let host = webhook_host(url)?;
    let client = HttpClient::new(Duration::from_secs(30))?;
    // Never echo the URL; client errors are redacted below.
    client
        .post_json(url, &body)
        .await
        .and_then(|r| r.ok())
        .map_err(|e| anyhow::anyhow!("{}", redact(&e.to_string(), url)))
        .with_context(|| format!("posting to webhook at {host}"))?;
    eprintln!(
        "reddog notify: sent {} finding(s) to {host}",
        picked.len().min(args.limit)
    );
    Ok(())
}

/// Hostname for diagnostics. Rejects non-HTTPS URLs and URLs with
/// userinfo without echoing them.
fn webhook_host(url: &str) -> Result<String> {
    let Some(rest) = url.strip_prefix("https://") else {
        bail!("webhook must be an https:// URL");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        bail!("webhook URL must not contain user:password@");
    }
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty() {
        bail!("webhook URL has no host");
    }
    Ok(host.to_string())
}

/// Remove the URL, and everything after its host, from an error message.
fn redact(msg: &str, url: &str) -> String {
    let mut out = msg.replace(url, "[webhook]");
    let rest = url.trim_start_matches("https://");
    if let Some((_, tail)) = rest.split_once(['/', '?', '#'])
        && !tail.is_empty()
    {
        out = out.replace(tail, "[redacted]");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, FindingStatus, Location, Summary};

    fn f(sev: Severity, title: &str) -> Finding {
        Finding::new(
            "deps",
            title.to_lowercase(),
            Category::Vulnerability,
            sev,
            title,
            Location::File {
                path: "a.py".into(),
                line: Some(3),
            },
        )
    }

    fn report(findings: Vec<Finding>) -> Report {
        let now = chrono::Utc::now();
        Report {
            tool: "reddog".into(),
            version: "0".into(),
            scan_id: "s".into(),
            mode: "code".into(),
            started_at: now,
            finished_at: now,
            targets: vec![],
            runs: vec![],
            summary: Summary::from_findings(&findings),
            findings,
            gate: None,
            upgrades: vec![],
            license_obligations: None,
        }
    }

    #[test]
    fn selects_active_new_and_severe() {
        let mut sup = f(Severity::Critical, "Suppressed");
        sup.status = Some(FindingStatus::Suppressed { reason: "x".into() });
        let old = f(Severity::High, "Old");
        let r = report(vec![
            f(Severity::Low, "Low"),
            f(Severity::Critical, "Crit"),
            old.clone(),
            sup,
        ]);
        let b = report(vec![old]);
        let all: Vec<_> = select(&r, None, Severity::High)
            .iter()
            .map(|f| f.title.clone())
            .collect();
        assert_eq!(all, ["Crit", "Old"]);
        let new: Vec<_> = select(&r, Some(&b), Severity::High)
            .iter()
            .map(|f| f.title.clone())
            .collect();
        assert_eq!(new, ["Crit"]);
    }

    #[test]
    fn payload_formats_and_limit() {
        let r = report(
            (0..5)
                .map(|i| f(Severity::High, &format!("T{i}")))
                .collect(),
        );
        let p = select(&r, None, Severity::High);
        let slack = payload(&r, &p, false, Format::Slack, 2);
        let txt = slack["blocks"][1]["text"]["text"].as_str().unwrap();
        assert!(
            txt.contains("[HIGH] T0") && txt.contains("…and 3 more"),
            "{txt}"
        );
        assert!(slack["text"].as_str().unwrap().contains("5 active"));
        let j = payload(&r, &p, true, Format::Json, 2);
        assert_eq!(j["findings"].as_array().unwrap().len(), 2);
        assert_eq!(j["more"], 3);
        assert!(
            payload(&r, &p, false, Format::Teams, 2)["text"]
                .as_str()
                .unwrap()
                .contains("a.py:3")
        );
    }

    #[test]
    fn webhook_host_never_includes_credentials() {
        assert_eq!(
            webhook_host("https://hooks.slack.com/services/T/B/X").unwrap(),
            "hooks.slack.com"
        );
        assert_eq!(
            webhook_host("https://example.com:8443/h").unwrap(),
            "example.com"
        );
        let e = webhook_host("https://user:s3cr3t@example.com/hook")
            .unwrap_err()
            .to_string();
        assert!(!e.contains("s3cr3t"), "{e}");
        let e = webhook_host("http://example.com/s3cr3t")
            .unwrap_err()
            .to_string();
        assert!(!e.contains("s3cr3t"));
    }

    #[test]
    fn redacts_webhook_path() {
        let url = "https://hooks.slack.com/services/T000/B000/XXXX";
        let m = redact(
            "error for https://hooks.slack.com/services/T000/B000/XXXX",
            url,
        );
        assert!(!m.contains("XXXX"), "{m}");
        assert!(!redact("path services/T000/B000/XXXX", url).contains("XXXX"));
    }
}
