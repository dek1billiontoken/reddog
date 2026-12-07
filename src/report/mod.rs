pub mod html;
pub mod sarif;
pub mod sbom_compare;
pub mod upgrade;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;

use crate::model::{Priority, Report, RunStatus, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Json,
    Sarif,
    Html,
}

impl Format {
    pub fn file_name(self) -> &'static str {
        match self {
            Format::Json => "reddog-report.json",
            Format::Sarif => "reddog-report.sarif",
            Format::Html => "reddog-report.html",
        }
    }
}

pub fn write_all(report: &Report, dir: &Path, formats: &[Format]) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut written = Vec::new();
    for f in formats {
        let path = dir.join(f.file_name());
        let body = match f {
            Format::Json => serde_json::to_string_pretty(report)?,
            Format::Sarif => serde_json::to_string_pretty(&sarif::build(report))?,
            Format::Html => html::render(report),
        };
        std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

pub fn load(path: &Path) -> Result<Report> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a reddog JSON report", path.display()))
}

/// Human summary for terminals (stderr).
pub fn console_summary(report: &Report) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "\nreddog {} — mode {} — scan {}\n",
        report.version, report.mode, report.scan_id
    ));
    s.push_str("\nScanners:\n");
    for r in &report.runs {
        let state = match &r.status {
            RunStatus::Completed => "ok".to_string(),
            RunStatus::Partial { errors } => format!("partial ({})", errors.join("; ")),
            RunStatus::Skipped { reason } => format!("skipped ({reason})"),
            RunStatus::Failed { error } => format!("FAILED ({error})"),
        };
        s.push_str(&format!(
            "  {:<10} {:>5} findings  {:>7.1}s  {:<38} {state}\n",
            r.scanner,
            r.findings,
            r.duration_ms as f64 / 1000.0,
            truncate(&r.engine, 38)
        ));
    }
    let artifacts: Vec<&String> = report.runs.iter().flat_map(|r| &r.artifacts).collect();
    if !artifacts.is_empty() {
        s.push_str("\nArtifacts:\n");
        for a in artifacts {
            s.push_str(&format!("  {a}\n"));
        }
    }
    let sm = &report.summary;
    s.push_str(&format!(
        "\nActive findings: {}  (suppressed {}, baseline {})\n",
        sm.active, sm.suppressed, sm.baseline
    ));
    for sev in Severity::ALL_DESC {
        s.push_str(&format!(
            "  {:<9} {}\n",
            sev.as_str(),
            sm.by_severity.get(&sev).copied().unwrap_or(0)
        ));
    }
    if !sm.by_priority.is_empty() {
        s.push_str(&format!(
            "\nActionable: {} (now {}, soon {}) · duplicates merged {}\n",
            sm.actionable,
            sm.by_priority.get(&Priority::Now).copied().unwrap_or(0),
            sm.by_priority.get(&Priority::Soon).copied().unwrap_or(0),
            sm.duplicates
        ));
    }
    let mut top: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.is_active() && f.duplicate_of.is_none() && f.severity >= Severity::High)
        .collect();
    top.sort_by_key(|f| {
        (
            f.triage
                .as_ref()
                .map(|t| t.priority)
                .unwrap_or(Priority::Track),
            std::cmp::Reverse(f.severity),
        )
    });
    if !top.is_empty() {
        top.truncate(15);
        s.push_str("\nTop issues:\n");
        for f in top {
            let priority = f
                .triage
                .as_ref()
                .map(|t| t.priority.as_str())
                .unwrap_or("-");
            s.push_str(&format!(
                "  [{} · {}] {} — {} ({})\n",
                f.severity.as_str().to_uppercase(),
                priority,
                f.title,
                f.location,
                f.scanner
            ));
        }
    }
    s
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n - 1).collect::<String>())
    }
}
