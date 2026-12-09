//! Scanner registry and orchestration. Code and host phases run concurrently;
//! inside the host phase, web/TLS checks wait for port discovery and nuclei
//! waits for web discovery.

pub mod code;
pub mod host;
pub mod network;

use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::config::{Images, LicensePolicy};
use crate::model::{Finding, RunStatus, ScannerRun};
use crate::runner::DockerMode;
use host::ssh_audit::SshTarget;
use host::targets::Target;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ScannerId {
    Secrets,
    GitHistory,
    Sast,
    Iac,
    Deps,
    License,
    Image,
    Binaries,
    ComponentRisk,
    AiModels,
    Semgrep,
    TrivyFs,
    Gitleaks,
    TrivyImage,
    Sbom,
    Ports,
    Udp,
    Web,
    Tls,
    Nmap,
    Nuclei,
    SshAudit,
    NetworkInventory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Machines: network services, TLS, web, credentialed SSH audit.
    Host,
    /// Software supply chain: source code (secrets, SAST, dependencies, IaC,
    /// licenses, SBOM) and container images.
    Code,
    /// Local network configuration inventory.
    Network,
    /// Code, host, and local network configuration.
    All,
}

impl Mode {
    pub fn includes(self, d: Domain) -> bool {
        matches!(
            (self, d),
            (Mode::All, _)
                | (Mode::Host, Domain::Host)
                | (Mode::Code, Domain::Code)
                | (Mode::Network, Domain::Network)
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Host => "host",
            Mode::Code => "code",
            Mode::Network => "network",
            Mode::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    Code,
    Host,
    Network,
}

impl ScannerId {
    pub const ALL: [ScannerId; 23] = [
        ScannerId::Secrets,
        ScannerId::GitHistory,
        ScannerId::Sast,
        ScannerId::Iac,
        ScannerId::Deps,
        ScannerId::License,
        ScannerId::Image,
        ScannerId::Binaries,
        ScannerId::ComponentRisk,
        ScannerId::AiModels,
        ScannerId::Semgrep,
        ScannerId::TrivyFs,
        ScannerId::Gitleaks,
        ScannerId::TrivyImage,
        ScannerId::Sbom,
        ScannerId::Ports,
        ScannerId::Udp,
        ScannerId::Web,
        ScannerId::Tls,
        ScannerId::Nmap,
        ScannerId::Nuclei,
        ScannerId::SshAudit,
        ScannerId::NetworkInventory,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ScannerId::Secrets => "secrets",
            ScannerId::GitHistory => "git-history",
            ScannerId::Sast => "sast",
            ScannerId::Iac => "iac",
            ScannerId::Deps => "deps",
            ScannerId::License => "license",
            ScannerId::Image => "image",
            ScannerId::Binaries => "binaries",
            ScannerId::ComponentRisk => "component-risk",
            ScannerId::AiModels => "ai-models",
            ScannerId::Semgrep => "semgrep",
            ScannerId::TrivyFs => "trivy-fs",
            ScannerId::Gitleaks => "gitleaks",
            ScannerId::TrivyImage => "trivy-image",
            ScannerId::Sbom => "sbom",
            ScannerId::Ports => "ports",
            ScannerId::Udp => "udp",
            ScannerId::Web => "web",
            ScannerId::Tls => "tls",
            ScannerId::Nmap => "nmap",
            ScannerId::Nuclei => "nuclei",
            ScannerId::SshAudit => "ssh-audit",
            ScannerId::NetworkInventory => "network-inventory",
        }
    }

    pub fn domain(self) -> Domain {
        match self {
            ScannerId::Secrets
            | ScannerId::GitHistory
            | ScannerId::Sast
            | ScannerId::Iac
            | ScannerId::Deps
            | ScannerId::License
            | ScannerId::Image
            | ScannerId::Binaries
            | ScannerId::ComponentRisk
            | ScannerId::AiModels
            | ScannerId::Semgrep
            | ScannerId::TrivyFs
            | ScannerId::Gitleaks
            | ScannerId::TrivyImage
            | ScannerId::Sbom => Domain::Code,
            ScannerId::NetworkInventory => Domain::Network,
            _ => Domain::Host,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            ScannerId::Secrets => "Built-in secret detection in the working tree",
            ScannerId::GitHistory => "Built-in secret detection in added lines of git history",
            ScannerId::Sast => {
                "Built-in SAST rule pack (injection, XSS, unsafe deserialization, TLS off)"
            }
            ScannerId::Iac => "Built-in Dockerfile, docker-compose and Kubernetes misconfiguration",
            ScannerId::Deps => "Built-in lockfile inventory matched against OSV.dev advisories",
            ScannerId::License => {
                "Built-in license detection and policy (LICENSE files, SPDX headers, lockfiles)"
            }
            ScannerId::Image => {
                "Built-in container image inventory (registry pull or docker save) matched against OSV"
            }
            ScannerId::Binaries => {
                "Built-in binary SCA: Go buildinfo, cargo-auditable, JAR/WAR, .NET deps.json"
            }
            ScannerId::ComponentRisk => {
                "Built-in operational risk: inactive or outdated components (deps.dev release data)"
            }
            ScannerId::AiModels => {
                "Built-in AI model supply chain: pickle model files, Hugging Face references"
            }
            ScannerId::Semgrep => "SAST rules (Semgrep)",
            ScannerId::TrivyFs => {
                "Dependency CVEs, IaC/Dockerfile misconfiguration, license compliance (Trivy)"
            }
            ScannerId::Gitleaks => "Secrets including git history (Gitleaks)",
            ScannerId::TrivyImage => {
                "Container image OS/package CVEs, embedded secrets, licenses (Trivy)"
            }
            ScannerId::Sbom => {
                "Built-in CycloneDX or SPDX SBOM for source paths and container images"
            }
            ScannerId::Ports => "Built-in TCP scan, risky exposure, unauthenticated service probes",
            ScannerId::Udp => {
                "Built-in UDP probes: open DNS resolver, NTP monlist/mode 6, SNMP public, SSDP, memcached"
            }
            ScannerId::Web => {
                "Built-in HTTP security headers (HSTS, CSP strength), redirects, cookies, CORS, sensitive paths"
            }
            ScannerId::Tls => {
                "Built-in certificate checks plus raw-handshake legacy protocol/weak cipher probe"
            }
            ScannerId::Nmap => "Service versions, vulners CVE match, legacy TLS (nmap)",
            ScannerId::Nuclei => "Template-based vulnerability checks (Nuclei)",
            ScannerId::SshAudit => "Credentialed Linux audit over SSH (patches, sshd, firewall)",
            ScannerId::NetworkInventory => "Local network interfaces and routing table",
        }
    }

    /// Third-party scanner engines (installed binary, else pinned Docker
    /// image). They run by default; `--no-external` restricts a scan to the
    /// built-in Rust scanners.
    pub fn is_external(self) -> bool {
        matches!(
            self,
            ScannerId::Semgrep
                | ScannerId::TrivyFs
                | ScannerId::Gitleaks
                | ScannerId::TrivyImage
                | ScannerId::Nmap
                | ScannerId::Nuclei
        )
    }

    /// External binary, if any. Built-in scanners return None.
    pub fn external_tool(self) -> Option<&'static str> {
        match self {
            ScannerId::Semgrep => Some("semgrep"),
            ScannerId::TrivyFs | ScannerId::TrivyImage => Some("trivy"),
            ScannerId::Gitleaks => Some("gitleaks"),
            ScannerId::Nmap => Some("nmap"),
            ScannerId::Nuclei => Some("nuclei"),
            ScannerId::SshAudit => Some("ssh"),
            _ => None,
        }
    }
}

pub struct ScanContext {
    pub mode: Mode,
    pub paths: Vec<PathBuf>,
    pub targets: Vec<Target>,
    pub ssh_targets: Vec<SshTarget>,
    pub port_spec: String,
    pub ports: Vec<u16>,
    pub docker: DockerMode,
    pub concurrency: usize,
    pub connect_timeout: Duration,
    pub tool_timeout: Duration,
    pub include_ignored: bool,
    pub ssh_trivy: bool,
    pub images: Images,
    pub semgrep_config: Vec<String>,
    pub nmap_scripts: String,
    pub selected: Vec<ScannerId>,
    /// Container image references (registry/name:tag or @digest).
    pub container_images: Vec<String>,
    /// Local `docker save` / OCI layout archives (validated existing files).
    pub image_archives: Vec<PathBuf>,
    /// Existing CycloneDX/SPDX JSON SBOM files to re-scan without source/build.
    pub sboms: Vec<PathBuf>,
    pub license: LicensePolicy,
    pub sbom_format: SbomFormat,
    /// Where scanners may write artifacts (the per-scan report directory).
    pub artifact_dir: PathBuf,
    /// No network lookups (OSV, KEV, EPSS, deps.dev).
    pub offline: bool,
    /// OSV API base, overridable for an internal mirror.
    pub osv_url: String,
    /// Local directory holding offline intel files (kev.json, epss.csv/json, osv/).
    pub intel_dir: PathBuf,
    /// Optional pre-synced Trivy cache directory for offline external scans.
    pub trivy_cache_dir: Option<PathBuf>,
    /// Optional local Nuclei templates directory or file.
    pub nuclei_templates: Option<PathBuf>,
    /// Commits to inspect in git-history.
    pub git_depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SbomFormat {
    Cyclonedx,
    SpdxJson,
}

impl SbomFormat {
    pub fn extension(self) -> &'static str {
        match self {
            SbomFormat::Cyclonedx => "cdx.json",
            SbomFormat::SpdxJson => "spdx.json",
        }
    }
}

pub struct Outcome {
    pub engine: String,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub artifacts: Vec<PathBuf>,
}

impl Outcome {
    pub fn new(engine: impl Into<String>, findings: Vec<Finding>) -> Self {
        Outcome {
            engine: engine.into(),
            findings,
            errors: Vec::new(),
            artifacts: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum ScanError {
    Skip(String),
    Fail(anyhow::Error),
}

impl From<anyhow::Error> for ScanError {
    fn from(e: anyhow::Error) -> Self {
        ScanError::Fail(e)
    }
}

pub type ScanResult = Result<Outcome, ScanError>;

/// Progress lines go to stderr so stdout stays machine-readable.
async fn timed<F>(id: ScannerId, quiet: bool, fut: F) -> (ScannerRun, Vec<Finding>)
where
    F: Future<Output = ScanResult>,
{
    if !quiet {
        eprintln!("[reddog] ▶ {}", id.name());
    }
    let start = Instant::now();
    let result = fut.await;
    let duration_ms = start.elapsed().as_millis();
    let (engine, status, findings, artifacts) = match result {
        Ok(o) => {
            let status = if o.errors.is_empty() {
                RunStatus::Completed
            } else {
                RunStatus::Partial { errors: o.errors }
            };
            let artifacts = o
                .artifacts
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            (o.engine, status, o.findings, artifacts)
        }
        Err(ScanError::Skip(reason)) => (
            "-".into(),
            RunStatus::Skipped { reason },
            Vec::new(),
            Vec::new(),
        ),
        Err(ScanError::Fail(e)) => (
            "-".into(),
            RunStatus::Failed {
                error: format!("{e:#}"),
            },
            Vec::new(),
            Vec::new(),
        ),
    };
    if !quiet {
        let state = match &status {
            RunStatus::Completed => format!("{} findings", findings.len()),
            RunStatus::Partial { errors } => {
                format!("{} findings, {} errors", findings.len(), errors.len())
            }
            RunStatus::Skipped { reason } => format!("skipped: {reason}"),
            RunStatus::Failed { error } => format!("FAILED: {error}"),
        };
        eprintln!(
            "[reddog] ■ {} ({:.1}s) {state}",
            id.name(),
            duration_ms as f64 / 1000.0
        );
    }
    (
        ScannerRun {
            scanner: id.name().into(),
            engine,
            status,
            duration_ms,
            findings: findings.len(),
            artifacts,
        },
        findings,
    )
}

pub async fn run_all(ctx: &ScanContext, quiet: bool) -> (Vec<ScannerRun>, Vec<Finding>) {
    let on = |id: ScannerId| ctx.selected.contains(&id) && ctx.mode.includes(id.domain());

    let code_phase = async {
        let mut jobs: Vec<std::pin::Pin<Box<dyn Future<Output = _> + Send + '_>>> = Vec::new();
        if on(ScannerId::Secrets) {
            jobs.push(Box::pin(timed(
                ScannerId::Secrets,
                quiet,
                code::run_secrets(ctx),
            )));
        }
        if on(ScannerId::GitHistory) {
            jobs.push(Box::pin(timed(
                ScannerId::GitHistory,
                quiet,
                code::run_git_history(ctx),
            )));
        }
        if on(ScannerId::Sast) {
            jobs.push(Box::pin(timed(ScannerId::Sast, quiet, code::run_sast(ctx))));
        }
        if on(ScannerId::Iac) {
            jobs.push(Box::pin(timed(ScannerId::Iac, quiet, code::run_iac(ctx))));
        }
        if on(ScannerId::Deps) {
            jobs.push(Box::pin(timed(ScannerId::Deps, quiet, code::run_deps(ctx))));
        }
        if on(ScannerId::License) {
            jobs.push(Box::pin(timed(
                ScannerId::License,
                quiet,
                code::run_license(ctx),
            )));
        }
        if on(ScannerId::Image) {
            jobs.push(Box::pin(timed(
                ScannerId::Image,
                quiet,
                code::run_image(ctx),
            )));
        }
        if on(ScannerId::Binaries) {
            jobs.push(Box::pin(timed(
                ScannerId::Binaries,
                quiet,
                code::run_binaries(ctx),
            )));
        }
        if on(ScannerId::ComponentRisk) {
            jobs.push(Box::pin(timed(
                ScannerId::ComponentRisk,
                quiet,
                code::run_component_risk(ctx),
            )));
        }
        if on(ScannerId::AiModels) {
            jobs.push(Box::pin(timed(
                ScannerId::AiModels,
                quiet,
                code::run_ai_models(ctx),
            )));
        }
        if on(ScannerId::Semgrep) {
            jobs.push(Box::pin(timed(
                ScannerId::Semgrep,
                quiet,
                code::run_semgrep(ctx),
            )));
        }
        if on(ScannerId::TrivyFs) {
            jobs.push(Box::pin(timed(
                ScannerId::TrivyFs,
                quiet,
                code::run_trivy_fs(ctx),
            )));
        }
        if on(ScannerId::Gitleaks) {
            jobs.push(Box::pin(timed(
                ScannerId::Gitleaks,
                quiet,
                code::run_gitleaks(ctx),
            )));
        }
        if on(ScannerId::TrivyImage) {
            jobs.push(Box::pin(timed(
                ScannerId::TrivyImage,
                quiet,
                code::run_trivy_image(ctx),
            )));
        }
        if on(ScannerId::Sbom) {
            jobs.push(Box::pin(timed(ScannerId::Sbom, quiet, code::run_sbom(ctx))));
        }
        futures::future::join_all(jobs).await
    };

    let host_phase = async {
        let mut results = Vec::new();
        let mut open = Vec::new();
        let mut web = Vec::new();

        let ports_job = async {
            if on(ScannerId::Ports) {
                Some(timed(ScannerId::Ports, quiet, host::run_ports(ctx, &mut open)).await)
            } else {
                None
            }
        };
        let nmap_job = async {
            if on(ScannerId::Nmap) {
                Some(timed(ScannerId::Nmap, quiet, host::run_nmap(ctx)).await)
            } else {
                None
            }
        };
        let ssh_job = async {
            if on(ScannerId::SshAudit) {
                Some(timed(ScannerId::SshAudit, quiet, host::run_ssh_audit(ctx)).await)
            } else {
                None
            }
        };
        let udp_job = async {
            if on(ScannerId::Udp) {
                Some(timed(ScannerId::Udp, quiet, host::run_udp(ctx)).await)
            } else {
                None
            }
        };
        let (a, b, c, u) = tokio::join!(ports_job, nmap_job, ssh_job, udp_job);
        results.extend([a, b, c, u].into_iter().flatten());

        let web_job = async {
            if on(ScannerId::Web) {
                Some(timed(ScannerId::Web, quiet, host::run_web(ctx, &open, &mut web)).await)
            } else {
                None
            }
        };
        let tls_job = async {
            if on(ScannerId::Tls) {
                Some(timed(ScannerId::Tls, quiet, host::run_tls(ctx, &open)).await)
            } else {
                None
            }
        };
        let (d, e) = tokio::join!(web_job, tls_job);
        results.extend([d, e].into_iter().flatten());

        if on(ScannerId::Nuclei) {
            results.push(timed(ScannerId::Nuclei, quiet, host::run_nuclei(ctx, &web)).await);
        }
        results
    };

    let network_phase = async {
        if on(ScannerId::NetworkInventory) {
            Some(timed(ScannerId::NetworkInventory, quiet, network::inventory(ctx)).await)
        } else {
            None
        }
    };
    let (code_results, host_results, network_result) =
        tokio::join!(code_phase, host_phase, network_phase);
    let mut runs = Vec::new();
    let mut findings = Vec::new();
    for (run, f) in code_results
        .into_iter()
        .chain(host_results)
        .chain(network_result)
    {
        runs.push(run);
        findings.extend(f);
    }
    dedupe(&mut findings);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.to_string().cmp(&b.location.to_string()))
    });
    (runs, findings)
}

/// Several scanners can report the same issue at the same place (e.g. two
/// paths to the same file); keep the first occurrence per fingerprint.
fn dedupe(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.fingerprint.clone()));
}
