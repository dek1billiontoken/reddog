//! Enterprise multi-repository fleet aggregation (`reddog fleet`).
//!
//! Aggregates multiple `reddog-report.json` files across repositories against
//! an organizational severity gate, separating native vs. external engine
//! findings and producing an executive summary in table, JSON, or Markdown.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::engine::ExitCode;
use crate::model::{Severity, scanner_origin};
use crate::report;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FleetFormat {
    Table,
    Json,
    Markdown,
}

#[derive(Debug, Args)]
pub struct FleetArgs {
    /// One or more saved `reddog-report.json` files (or directories holding them).
    #[arg(required = true)]
    pub reports: Vec<PathBuf>,
    /// Fail fleet gate when any repo has active findings at or above this severity.
    #[arg(long, value_enum)]
    pub fail_on: Option<Severity>,
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: FleetFormat,
}

#[derive(Serialize, Debug, Clone)]
pub struct RepoStatus {
    pub target: String,
    pub report_path: String,
    pub active: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub native_findings: usize,
    pub external_findings: usize,
    pub passed: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct FleetReport {
    pub repos_total: usize,
    pub repos_passed: usize,
    pub repos_failed: usize,
    pub total_active: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    pub by_origin: BTreeMap<String, usize>,
    pub repos: Vec<RepoStatus>,
}

fn collect_report_files(inputs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in inputs {
        if p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            let direct = p.join("reddog-report.json");
            if direct.is_file() {
                out.push(direct);
            } else if let Ok(entries) = std::fs::read_dir(p) {
                for entry in entries.flatten() {
                    let candidate = entry.path().join("reddog-report.json");
                    if candidate.is_file() {
                        out.push(candidate);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

pub fn build_fleet(paths: &[PathBuf], fail_on: Option<Severity>) -> Result<FleetReport> {
    let files = collect_report_files(paths);
    if files.is_empty() {
        anyhow::bail!("no reddog-report.json files found in the given paths");
    }
    let mut repos = Vec::with_capacity(files.len());
    let mut by_severity: BTreeMap<Severity, usize> = BTreeMap::new();
    let mut by_origin: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_active = 0usize;

    for fpath in files {
        let rep =
            report::load(&fpath).with_context(|| format!("loading report {}", fpath.display()))?;
        let mut active = 0usize;
        let mut critical = 0usize;
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut low = 0usize;
        let mut native_findings = 0usize;
        let mut external_findings = 0usize;
        let mut failed_gate = false;

        for f in &rep.findings {
            if f.status.is_some() || f.duplicate_of.is_some() {
                continue;
            }
            active += 1;
            total_active += 1;
            *by_severity.entry(f.severity).or_default() += 1;
            let origin = scanner_origin(&f.scanner);
            *by_origin.entry(origin.to_string()).or_default() += 1;
            if origin == "external" {
                external_findings += 1;
            } else {
                native_findings += 1;
            }
            match f.severity {
                Severity::Critical => critical += 1,
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
                Severity::Info => {}
            }
            if let Some(min) = fail_on
                && f.severity >= min
            {
                failed_gate = true;
            }
        }

        let target = rep
            .targets
            .first()
            .cloned()
            .unwrap_or_else(|| fpath.display().to_string());
        repos.push(RepoStatus {
            target,
            report_path: fpath.display().to_string(),
            active,
            critical,
            high,
            medium,
            low,
            native_findings,
            external_findings,
            passed: !failed_gate,
        });
    }

    let repos_passed = repos.iter().filter(|r| r.passed).count();
    let repos_failed = repos.len() - repos_passed;
    Ok(FleetReport {
        repos_total: repos.len(),
        repos_passed,
        repos_failed,
        total_active,
        by_severity,
        by_origin,
        repos,
    })
}

pub fn run(args: &FleetArgs) -> Result<ExitCode> {
    let fleet = build_fleet(&args.reports, args.fail_on)?;
    match args.format {
        FleetFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&fleet)?);
        }
        FleetFormat::Markdown => {
            println!("# RedDog Fleet Security Summary\n");
            println!(
                "- Repositories: **{}** (Pass: **{}**, Fail: **{}**)",
                fleet.repos_total, fleet.repos_passed, fleet.repos_failed
            );
            println!(
                "- Active findings: **{}** (Native: **{}**, External: **{}**)\n",
                fleet.total_active,
                fleet.by_origin.get("native").copied().unwrap_or(0),
                fleet.by_origin.get("external").copied().unwrap_or(0)
            );
            println!("| Target | Active | Crit | High | Med | Native | Ext | Status |");
            println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |");
            for r in &fleet.repos {
                println!(
                    "| {} | {} | {} | {} | {} | {} | {} | {} |",
                    r.target,
                    r.active,
                    r.critical,
                    r.high,
                    r.medium,
                    r.native_findings,
                    r.external_findings,
                    if r.passed { "PASS" } else { "FAIL" }
                );
            }
        }
        FleetFormat::Table => {
            println!(
                "{:<36} {:>6} {:>5} {:>5} {:>6} {:>6} {:>6}",
                "TARGET", "ACTIVE", "CRIT", "HIGH", "NATIVE", "EXT", "STATUS"
            );
            for r in &fleet.repos {
                println!(
                    "{:<36} {:>6} {:>5} {:>5} {:>6} {:>6} {:>6}",
                    r.target,
                    r.active,
                    r.critical,
                    r.high,
                    r.native_findings,
                    r.external_findings,
                    if r.passed { "PASS" } else { "FAIL" }
                );
            }
        }
    }
    Ok(if fleet.repos_failed > 0 {
        ExitCode::GateFailed
    } else {
        ExitCode::Ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding, Location, Report, Summary};
    use tempfile::tempdir;

    #[test]
    fn aggregates_multiple_repo_reports_and_enforces_fleet_gate() {
        let dir = tempdir().unwrap();
        let p1 = dir.path().join("repo-a.json");
        let p2 = dir.path().join("repo-b.json");

        let f1 = Finding::new(
            "sast",
            "taint.js.sqli",
            Category::CodeWeakness,
            Severity::High,
            "SQLi",
            Location::File {
                path: "a.js".into(),
                line: Some(10),
            },
        );
        let f2 = Finding::new(
            "trivy",
            "CVE-2026-0001",
            Category::CodeWeakness,
            Severity::Low,
            "Low CVE",
            Location::Package {
                name: "x".into(),
                version: "1.0.0".into(),
                target: "package-lock.json".into(),
            },
        );

        let r1 = Report {
            tool: "reddog".into(),
            version: "0.5.1".into(),
            scan_id: "s1".into(),
            mode: "code".into(),
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            targets: vec!["repo-a".into()],
            runs: vec![],
            summary: Summary::from_findings(std::slice::from_ref(&f1)),
            findings: vec![f1],
            gate: None,
            upgrades: vec![],
            license_obligations: None,
        };
        let r2 = Report {
            tool: "reddog".into(),
            version: "0.5.1".into(),
            scan_id: "s2".into(),
            mode: "code".into(),
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            targets: vec!["repo-b".into()],
            runs: vec![],
            summary: Summary::from_findings(std::slice::from_ref(&f2)),
            findings: vec![f2],
            gate: None,
            upgrades: vec![],
            license_obligations: None,
        };

        std::fs::write(&p1, serde_json::to_string(&r1).unwrap()).unwrap();
        std::fs::write(&p2, serde_json::to_string(&r2).unwrap()).unwrap();

        let fleet = build_fleet(&[p1, p2], Some(Severity::High)).unwrap();
        assert_eq!(fleet.repos_total, 2);
        assert_eq!(fleet.repos_passed, 1);
        assert_eq!(fleet.repos_failed, 1);
        assert_eq!(fleet.by_origin.get("native"), Some(&1));
        assert_eq!(fleet.by_origin.get("external"), Some(&1));
    }

    #[test]
    fn fails_closed_when_no_reports_found() {
        let dir = tempdir().unwrap();
        let err = build_fleet(&[dir.path().to_path_buf()], Some(Severity::High)).unwrap_err();
        assert!(
            err.to_string()
                .contains("no reddog-report.json files found")
        );
    }
}
