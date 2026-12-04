//! Application layer for the CLI: validates a scan request, enforces scope
//! guardrails, runs scanners and writes reports.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use ipnet::IpNet;
use serde::Serialize;

use crate::config::{self, Config};
use crate::model::{Finding, Gate, Report, RunStatus, Severity, Summary};
use crate::report::{self, Format};
use crate::runner::DockerMode;
use crate::scanners::code::validate_image_ref;
use crate::scanners::host::{ports, ssh_audit, targets};
use crate::scanners::{self, Mode, SbomFormat, ScanContext, ScannerId};

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub mode: Mode,
    pub paths: Vec<PathBuf>,
    pub targets: Vec<String>,
    pub ssh: Vec<String>,
    /// Container image references (code/all modes).
    pub images: Vec<String>,
    /// Local `docker save` / OCI layout archives (code/all modes).
    pub image_archives: Vec<PathBuf>,
    pub sbom_format: SbomFormat,
    pub ports: String,
    pub authorized: bool,
    pub only: Vec<ScannerId>,
    pub skip: Vec<ScannerId>,
    pub docker: DockerMode,
    pub concurrency: usize,
    pub connect_timeout: Duration,
    pub tool_timeout: Duration,
    pub max_hosts: usize,
    pub include_ignored: bool,
    pub ssh_trivy: bool,
    pub semgrep_config: Vec<String>,
    pub nmap_scripts: String,
    pub baseline: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub formats: Vec<Format>,
    pub fail_on: Option<Severity>,
    /// Gate on any active finding whose CVE is in CISA KEV.
    pub fail_on_kev: bool,
    pub strict: bool,
    pub quiet: bool,
    /// Skip outbound OSV/KEV/EPSS lookups (use local intel_dir cache if present).
    pub offline: bool,
    /// Directory containing offline vulnerability intelligence (kev.json, epss.*, osv/).
    pub intel_dir: Option<PathBuf>,
    /// Allow third-party scanner engines.
    pub with_external: bool,
    pub git_depth: usize,
}

impl ScanRequest {
    pub fn defaults(mode: Mode) -> Self {
        ScanRequest {
            mode,
            paths: Vec::new(),
            targets: Vec::new(),
            ssh: Vec::new(),
            images: Vec::new(),
            image_archives: Vec::new(),
            sbom_format: SbomFormat::Cyclonedx,
            ports: "top".into(),
            authorized: false,
            only: Vec::new(),
            skip: Vec::new(),
            docker: DockerMode::Auto,
            concurrency: 256,
            connect_timeout: Duration::from_millis(1500),
            tool_timeout: Duration::from_secs(1800),
            max_hosts: 256,
            include_ignored: false,
            ssh_trivy: false,
            semgrep_config: vec!["p/default".into()],
            nmap_scripts: "vulners,ssl-enum-ciphers".into(),
            baseline: None,
            out_dir: PathBuf::from("reddog-reports"),
            formats: vec![Format::Json, Format::Sarif, Format::Html],
            fail_on: None,
            fail_on_kev: false,
            strict: false,
            quiet: false,
            offline: false,
            intel_dir: None,
            with_external: false,
            git_depth: 1000,
        }
    }
}

pub struct ScanOutput {
    pub report: Report,
    pub written: Vec<PathBuf>,
    pub warnings: Vec<String>,
    pub gate: Gate,
}

pub enum ExitCode {
    Ok = 0,
    Error = 1,
    GateFailed = 2,
    ScannerFailed = 3,
}

impl ScanOutput {
    pub fn exit_code(&self) -> ExitCode {
        if self.gate.failed {
            ExitCode::GateFailed
        } else if !self.gate.scanner_failures.is_empty() {
            ExitCode::ScannerFailed
        } else {
            ExitCode::Ok
        }
    }
}

fn allowed_networks(cfg: &Config) -> Result<Vec<IpNet>> {
    let mut nets = cfg.allowed_networks.clone();
    if let Ok(raw) = std::env::var("REDDOG_ALLOWED_NETWORKS") {
        for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            nets.push(
                part.parse()
                    .with_context(|| format!("REDDOG_ALLOWED_NETWORKS: invalid CIDR `{part}`"))?,
            );
        }
    }
    Ok(nets)
}

pub async fn execute(req: ScanRequest, cfg: &Config) -> Result<ScanOutput> {
    let host_scan = req.mode.includes(scanners::Domain::Host);
    let code_scan = req.mode.includes(scanners::Domain::Code);
    let local_network = req.mode.includes(scanners::Domain::Network);

    if host_scan && !req.authorized {
        bail!(
            "host scanning requires explicit confirmation that you are authorized to test \
             every target (--authorized / \"authorized\": true)"
        );
    }
    if host_scan && req.targets.is_empty() && req.ssh.is_empty() {
        bail!("host mode needs at least one --target or --ssh");
    }
    if code_scan && req.paths.is_empty() && req.images.is_empty() && req.image_archives.is_empty() {
        bail!("code mode needs at least one --path, --image or --image-archive");
    }
    if req.mode != Mode::Network {
        for image in &req.images {
            validate_image_ref(image)?;
        }
        for archive in &req.image_archives {
            if !archive.is_file() {
                bail!("image archive {} is not a file", archive.display());
            }
        }
        for p in &req.paths {
            if !p.is_dir() {
                bail!("source path {} is not a directory", p.display());
            }
        }
    }

    let resolved = if host_scan {
        targets::resolve(&req.targets, req.max_hosts).await?
    } else {
        Vec::new()
    };
    let allow = allowed_networks(cfg)?;
    if !allow.is_empty() {
        for t in &resolved {
            if !allow.iter().any(|n| n.contains(&t.addr)) {
                bail!(
                    "target {} ({}) is outside the allowed networks {:?}",
                    t.name,
                    t.addr,
                    allow.iter().map(ToString::to_string).collect::<Vec<_>>()
                );
            }
        }
    }
    let ssh_targets = if host_scan {
        req.ssh
            .iter()
            .map(|s| ssh_audit::parse_target(s))
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let port_list = if host_scan {
        ports::parse_ports(&req.ports)?
    } else {
        Vec::new()
    };

    let external = req.with_external || cfg.external;
    let offline = req.offline || cfg.offline;
    let osv_url = cfg
        .osv_url
        .clone()
        .unwrap_or_else(|| crate::intel::DEFAULT_OSV_URL.to_string());
    crate::intel::http::Url::parse(&osv_url).context("osv_url")?;
    let kev_url = cfg
        .kev_url
        .clone()
        .unwrap_or_else(|| crate::intel::DEFAULT_KEV_URL.to_string());
    crate::intel::http::Url::parse(&kev_url).context("kev_url")?;
    let epss_url = cfg
        .epss_url
        .clone()
        .unwrap_or_else(|| crate::intel::DEFAULT_EPSS_URL.to_string());
    crate::intel::http::Url::parse(&epss_url).context("epss_url")?;
    let intel_dir =
        crate::intel::resolve_intel_dir(req.intel_dir.as_deref(), cfg.intel_dir.as_deref());
    // Naming an external scanner in --only is an explicit opt-in for it.
    let selected: Vec<ScannerId> = ScannerId::ALL
        .into_iter()
        .filter(|id| req.only.is_empty() || req.only.contains(id))
        .filter(|id| external || !id.is_external() || req.only.contains(id))
        .filter(|id| !req.skip.contains(id) && !cfg.skip.contains(id))
        .collect();

    let started_at = Utc::now();
    let scan_id = format!(
        "{}-{}",
        started_at.format("%Y%m%dT%H%M%SZ"),
        &crate::model::fingerprint(&[&started_at.to_rfc3339(), &std::process::id().to_string()])
            [..6]
    );
    let out_dir = req.out_dir.join(&scan_id);

    let ctx = ScanContext {
        mode: req.mode,
        paths: req.paths.clone(),
        targets: resolved,
        ssh_targets,
        port_spec: req.ports.clone(),
        ports: port_list,
        docker: req.docker,
        concurrency: req.concurrency,
        connect_timeout: req.connect_timeout,
        tool_timeout: req.tool_timeout,
        include_ignored: req.include_ignored,
        ssh_trivy: req.ssh_trivy,
        images: cfg.images.clone(),
        semgrep_config: if cfg.semgrep_config.is_empty() {
            req.semgrep_config.clone()
        } else {
            cfg.semgrep_config.clone()
        },
        nmap_scripts: req.nmap_scripts.clone(),
        selected,
        container_images: if code_scan {
            req.images.clone()
        } else {
            Vec::new()
        },
        image_archives: if code_scan {
            req.image_archives.clone()
        } else {
            Vec::new()
        },
        license: cfg.license.clone(),
        sbom_format: req.sbom_format,
        artifact_dir: out_dir.clone(),
        offline,
        osv_url,
        intel_dir: intel_dir.clone(),
        trivy_cache_dir: cfg.trivy_cache_dir.clone(),
        nuclei_templates: cfg.nuclei_templates.clone(),
        git_depth: req.git_depth,
    };
    let (runs, mut findings) = scanners::run_all(&ctx, req.quiet).await;

    let mut intel_warnings = Vec::new();
    if findings.iter().any(|f| !f.cve.is_empty()) {
        if offline {
            intel_warnings = crate::intel::exploit::enrich_offline(&intel_dir, &mut findings);
        } else {
            match crate::intel::http::HttpClient::new(Duration::from_secs(30)) {
                Ok(http) => {
                    intel_warnings = crate::intel::exploit::enrich_with_urls(
                        &http,
                        &intel_dir,
                        &kev_url,
                        &epss_url,
                        &mut findings,
                    )
                    .await;
                }
                Err(e) => {
                    intel_warnings.push(format!("exploit intelligence unavailable: {e:#}"));
                    intel_warnings.extend(crate::intel::exploit::enrich_offline(
                        &intel_dir,
                        &mut findings,
                    ));
                }
            }
        }
    }

    let baseline = req.baseline.as_deref().map(report::load).transpose()?;
    let mut warnings = config::apply_policy(
        &mut findings,
        &cfg.suppress,
        baseline.as_ref(),
        started_at.date_naive(),
    );
    warnings.extend(intel_warnings);

    let mut scope = Vec::new();
    if code_scan {
        scope.extend(req.paths.iter().map(|p| p.display().to_string()));
        scope.extend(req.images.iter().map(|i| format!("image:{i}")));
        scope.extend(
            req.image_archives
                .iter()
                .map(|p| format!("image-archive:{}", p.display())),
        );
    }
    if host_scan {
        scope.extend(req.targets.iter().cloned());
        scope.extend(req.ssh.iter().map(|s| format!("ssh:{s}")));
    }
    if local_network {
        scope.push("local-network".into());
    }
    let failed = findings.iter().filter(|f| f.is_active()).any(|f| {
        req.fail_on.is_some_and(|min| f.severity >= min)
            || (req.fail_on_kev && f.exploit.as_ref().is_some_and(|e| e.kev))
    });
    let scanner_failures = if req.strict {
        runs.iter()
            .filter(|r| matches!(r.status, RunStatus::Failed { .. }))
            .map(|r| r.scanner.clone())
            .collect()
    } else {
        Vec::new()
    };
    let gate = Gate {
        fail_on: req.fail_on,
        fail_on_kev: req.fail_on_kev,
        failed,
        scanner_failures,
    };
    let report = Report {
        tool: "reddog".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        scan_id: scan_id.clone(),
        mode: req.mode.as_str().into(),
        started_at,
        finished_at: Utc::now(),
        targets: scope,
        summary: Summary::from_findings(&findings),
        runs,
        findings,
        gate: Some(gate.clone()),
    };

    let written = report::write_all(&report, &out_dir, &req.formats)?;

    Ok(ScanOutput {
        report,
        written,
        warnings,
        gate,
    })
}

/// Compact, agent-oriented view of a finished scan.
#[derive(Serialize)]
pub struct AgentSummary<'a> {
    pub scan_id: &'a str,
    pub mode: &'a str,
    pub reports: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<&'a str>,
    pub summary: &'a Summary,
    pub scanners: Vec<AgentRun<'a>>,
    pub top_findings: Vec<CompactFinding<'a>>,
    pub gate: &'a Gate,
    pub warnings: &'a [String],
}

#[derive(Serialize)]
pub struct AgentRun<'a> {
    pub scanner: &'a str,
    pub status: &'a RunStatus,
    pub findings: usize,
}

#[derive(Serialize)]
pub struct CompactFinding<'a> {
    pub severity: Severity,
    pub title: &'a str,
    pub location: String,
    pub scanner: &'a str,
    pub rule_id: &'a str,
    pub fingerprint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<&'a str>,
    /// Listed in CISA Known Exploited Vulnerabilities.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kev: bool,
    /// FIRST EPSS exploitation probability (0-1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
}

impl<'a> CompactFinding<'a> {
    pub fn from(f: &'a Finding) -> Self {
        CompactFinding {
            severity: f.severity,
            title: &f.title,
            location: f.location.to_string(),
            scanner: &f.scanner,
            rule_id: &f.rule_id,
            fingerprint: &f.fingerprint,
            remediation: f.remediation.as_deref(),
            kev: f.exploit.as_ref().is_some_and(|e| e.kev),
            epss: f.exploit.as_ref().and_then(|e| e.epss),
        }
    }
}

/// Triage order: severity, then known exploitation, then exploit likelihood.
fn triage_key(f: &Finding) -> (Severity, bool, u32) {
    let kev = f.exploit.as_ref().is_some_and(|e| e.kev);
    let epss = f.exploit.as_ref().and_then(|e| e.epss).unwrap_or(0.0);
    (f.severity, kev, (epss * 1_000_000.0) as u32)
}

pub fn agent_summary(out: &ScanOutput, top: usize) -> AgentSummary<'_> {
    AgentSummary {
        scan_id: &out.report.scan_id,
        mode: &out.report.mode,
        reports: out
            .written
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        artifacts: out
            .report
            .runs
            .iter()
            .flat_map(|r| r.artifacts.iter().map(String::as_str))
            .collect(),
        summary: &out.report.summary,
        scanners: out
            .report
            .runs
            .iter()
            .map(|r| AgentRun {
                scanner: &r.scanner,
                status: &r.status,
                findings: r.findings,
            })
            .collect(),
        top_findings: {
            let mut active: Vec<&Finding> = out
                .report
                .findings
                .iter()
                .filter(|f| f.is_active() && f.severity >= Severity::Medium)
                .collect();
            active.sort_by_key(|f| std::cmp::Reverse(triage_key(f)));
            active
                .into_iter()
                .take(top)
                .map(CompactFinding::from)
                .collect()
        },
        gate: &out.gate,
        warnings: &out.warnings,
    }
}

#[derive(Serialize)]
pub struct Diff<'a> {
    pub new: Vec<CompactFinding<'a>>,
    pub fixed: Vec<CompactFinding<'a>>,
    pub unchanged: usize,
}

/// Compares two reports by fingerprint: what appeared and what was fixed.
pub fn diff<'a>(base: &'a Report, head: &'a Report) -> Diff<'a> {
    use std::collections::HashSet;
    let b: HashSet<&str> = base
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    let h: HashSet<&str> = head
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    Diff {
        new: head
            .findings
            .iter()
            .filter(|f| !b.contains(f.fingerprint.as_str()))
            .map(CompactFinding::from)
            .collect(),
        fixed: base
            .findings
            .iter()
            .filter(|f| !h.contains(f.fingerprint.as_str()))
            .map(CompactFinding::from)
            .collect(),
        unchanged: head
            .findings
            .iter()
            .filter(|f| b.contains(f.fingerprint.as_str()))
            .count(),
    }
}

/// Filters findings from a saved report (used by `reddog findings`).
pub fn query<'a>(
    report: &'a Report,
    min: Severity,
    scanner: Option<&str>,
    text: Option<&str>,
    include_inactive: bool,
) -> Vec<&'a Finding> {
    let text = text.map(str::to_ascii_lowercase);
    report
        .findings
        .iter()
        .filter(|f| include_inactive || f.is_active())
        .filter(|f| f.severity >= min)
        .filter(|f| scanner.is_none_or(|s| f.scanner == s))
        .filter(|f| {
            text.as_ref().is_none_or(|t| {
                format!(
                    "{} {} {} {}",
                    f.title,
                    f.rule_id,
                    f.location,
                    f.cve.join(" ")
                )
                .to_ascii_lowercase()
                .contains(t)
            })
        })
        .collect()
}
