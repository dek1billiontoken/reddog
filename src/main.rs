#![forbid(unsafe_code)]

mod ai_review;
mod bench;
mod callgraph;
mod config;
mod console;
mod console_api;
mod engine;
mod fix;
mod fleet;
mod intel;
mod model;
mod notify;
mod reachability;
mod report;
mod runner;
mod scanners;
mod self_check;
mod trend;
mod triage;
mod vex;
mod web;

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use config::Config;
use engine::{ExitCode, ScanRequest};
use model::{Priority, Severity};
use report::Format;
use runner::DockerMode;
use scanners::{Mode, ScannerId};

#[derive(Parser)]
#[command(
    name = "reddog",
    version,
    about = "Enterprise vulnerability assessment: machines, source code, or both",
    after_help = "Exit codes: 0 ok, 1 error, 2 --fail-on threshold reached, 3 scanner failed (--strict)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a vulnerability assessment.
    Scan(Box<ScanArgs>),
    /// Re-scan existing CycloneDX or SPDX JSON SBOMs against current vulnerability intelligence (no source or build needed).
    Rescan(RescanArgs),
    /// Score the scanners against labelled fixtures.
    Bench(bench::BenchArgs),
    /// Serve the local source-code scan console on loopback.
    #[command(visible_alias = "ui")]
    Console(console::ConsoleArgs),
    /// Serve the read-only web dashboard for saved JSON reports.
    Web(web::WebArgs),
    /// Verify reddog's own binary integrity (SHA-256) and file permissions.
    SelfCheck {
        /// Extra policy/config files to verify permissions and SHA-256 for (repeatable).
        #[arg(long = "config", value_name = "PATH")]
        configs: Vec<PathBuf>,
        /// Expected SHA-256 hex digest of the reddog binary (or REDDOG_SELF_SHA256).
        #[arg(long, value_name = "HEX")]
        expect_sha256: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show which scanners can run on this machine (local binary or Docker).
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// List available scanners.
    Scanners {
        #[arg(long)]
        json: bool,
    },
    /// Query findings in a saved JSON report.
    Findings(FindingsArgs),
    /// Apply a report's upgrade plan: edit pinned manifests, print lockfile commands.
    Fix(fix::FixArgs),
    /// Ask Claude whether code findings (SAST, secrets, IaC) are false positives.
    /// Sends masked source snippets to the Claude API; never run by `scan`.
    AiReview(ai_review::AiReviewArgs),
    /// Post a report summary to Slack, Teams or a webhook (no source code).
    Notify(notify::NotifyArgs),
    /// Export package findings of a saved report as an OpenVEX document.
    Vex {
        #[arg(long)]
        report: PathBuf,
        /// VEX author (person or organisation).
        #[arg(long, default_value = "reddog")]
        author: String,
        /// Write to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Enterprise multi-repo fleet summary & gate across multiple saved reports.
    Fleet(fleet::FleetArgs),
    /// Trend across saved reports: new / fixed per scan, MTTR, open age.
    Trend {
        /// Report files, or directories holding `<scan-id>/reddog-report.json`.
        #[arg(required = true)]
        reports: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Compare two JSON reports: new and fixed findings.
    Diff {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        head: PathBuf,
    },
    /// Compare package coverage between two CycloneDX or SPDX JSON SBOMs.
    CompareSbom {
        #[arg(long)]
        reference: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        /// Reddog JSON scan report from the same run as the candidate SBOM.
        #[arg(long)]
        candidate_report: Option<PathBuf>,
        /// JSON mapping of reviewed fork/upstream PURL pairs and their evidence.
        #[arg(long)]
        identity_map: Option<PathBuf>,
    },
    /// Manage offline vulnerability intelligence (sync KEV/EPSS/OSV or inspect status).
    Intel {
        #[command(subcommand)]
        action: IntelCommand,
    },
}

#[derive(Subcommand)]
enum IntelCommand {
    /// Download KEV, EPSS, and OSV advisories into a local offline bundle.
    Sync(IntelSyncArgs),
    /// Show the status of local offline vulnerability intelligence.
    Status {
        /// Directory holding offline intelligence files (defaults to config/env/cache).
        #[arg(long)]
        intel_dir: Option<PathBuf>,
        /// Policy file (default: ./reddog.toml when present).
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct IntelSyncArgs {
    /// Destination directory for the offline intel bundle (defaults to config/env/cache).
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Source directory whose lockfiles should be synced with OSV (repeatable).
    #[arg(short, long = "path")]
    paths: Vec<PathBuf>,
    /// CycloneDX or SPDX JSON SBOM file whose PURLs should be synced with OSV (repeatable).
    #[arg(long = "sbom")]
    sboms: Vec<PathBuf>,
    /// Saved reddog JSON report whose CVEs should be synced with EPSS (repeatable).
    #[arg(long = "report")]
    reports: Vec<PathBuf>,
    /// Policy file (default: ./reddog.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    skip_kev: bool,
    #[arg(long)]
    skip_epss: bool,
    #[arg(long)]
    skip_osv: bool,
    /// Download a whole OSV ecosystem export (repeatable), e.g. `Alpine`,
    /// `Debian:12`, `Ubuntu:24.04:LTS`, `Red Hat:enterprise_linux:9`. Works where
    /// the OSV API is blocked; covers container images without a prior scan.
    #[arg(long = "osv-ecosystem")]
    osv_ecosystems: Vec<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RescanArgs {
    /// CycloneDX or SPDX JSON SBOM file to re-scan (repeatable).
    #[arg(long = "sbom", required = true)]
    sboms: Vec<PathBuf>,
    /// Policy file (default: ./reddog.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Prior JSON report: findings already in it are marked baseline.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Output directory (a per-scan folder is created inside).
    #[arg(short, long, default_value = "reddog-reports")]
    out: PathBuf,
    /// Report formats to write.
    #[arg(short, long = "format", value_delimiter = ',', value_enum, default_values_t = vec![Format::Json, Format::Sarif, Format::Html])]
    formats: Vec<Format>,
    /// Exit with code 2 when any active finding is at or above this severity.
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,
    /// Exit with code 2 when any active finding is in CISA KEV.
    #[arg(long)]
    fail_on_kev: bool,
    /// Do not make outbound OSV/KEV/EPSS lookups (use local --intel-dir).
    #[arg(long)]
    offline: bool,
    /// Directory containing offline vulnerability intelligence (kev.json, epss.*, osv/).
    #[arg(long)]
    intel_dir: Option<PathBuf>,
    /// Distribution model for license conflict checks (internal, saas, binary, embedded).
    #[arg(long, value_enum)]
    distribution: Option<config::DistributionModel>,
    /// Print a JSON summary on stdout.
    #[arg(long)]
    json: bool,
    /// Suppress human-readable summary on stderr.
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// host = machines, code = source code, network = local network inventory, all = everything. Prompted when omitted on a terminal.
    #[arg(short, long, value_enum)]
    mode: Option<Mode>,
    /// Source directory to scan (repeatable).
    #[arg(short, long = "path")]
    paths: Vec<PathBuf>,
    /// Host, IP or CIDR to scan (repeatable).
    #[arg(short, long = "target")]
    targets: Vec<String>,
    /// File with one target per line (# comments allowed).
    #[arg(long)]
    targets_file: Option<PathBuf>,
    /// Credentialed SSH audit target: [user@]host[:port] or ssh_config alias (repeatable).
    #[arg(long = "ssh")]
    ssh: Vec<String>,
    /// Container image reference pulled anonymously from its registry and
    /// inventoried natively (repeatable; code/all mode).
    #[arg(long = "image")]
    images: Vec<String>,
    /// Local `docker save` or OCI layout archive (.tar/.tar.gz) to inventory
    /// (repeatable; code/all mode). Works offline and for private images.
    #[arg(long = "image-archive")]
    image_archives: Vec<PathBuf>,
    /// Existing CycloneDX or SPDX JSON SBOM file to re-scan against OSV/KEV/EPSS
    /// and license policy (repeatable; code/all mode).
    #[arg(long = "sbom")]
    sboms: Vec<PathBuf>,
    /// SBOM document format written by the `sbom` scanner.
    #[arg(long, value_enum, default_value = "cyclonedx")]
    sbom_format: scanners::SbomFormat,
    /// Distribution model for license conflict checks (internal, saas, binary, embedded).
    #[arg(long, value_enum)]
    distribution: Option<config::DistributionModel>,
    /// Ports: `top`, `all`, or a list like `22,80,8000-8100`.
    #[arg(long)]
    ports: Option<String>,
    /// Confirm you are authorized to test every host target. Required for host scans.
    #[arg(long)]
    authorized: bool,
    /// Run only these scanners.
    #[arg(long, value_enum, value_delimiter = ',')]
    only: Vec<ScannerId>,
    /// Skip these scanners.
    #[arg(long, value_enum, value_delimiter = ',')]
    skip: Vec<ScannerId>,
    #[arg(long, value_enum, default_value = "auto")]
    docker: DockerMode,
    /// Report directory; each scan writes to <out-dir>/<scan-id>/.
    #[arg(short, long, default_value = "reddog-reports")]
    out_dir: PathBuf,
    #[arg(
        short,
        long,
        value_enum,
        value_delimiter = ',',
        default_value = "json,sarif,html"
    )]
    format: Vec<Format>,
    /// Exit with code 2 when an active finding is at or above this severity.
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,
    /// Exit with code 2 when an active finding's CVE is in CISA KEV.
    #[arg(long)]
    fail_on_kev: bool,
    /// Exit with code 3 when any scanner fails.
    #[arg(long)]
    strict: bool,
    /// No outbound network lookups; read local intel_dir cache if available.
    #[arg(long)]
    offline: bool,
    /// Directory containing offline vulnerability intelligence (kev.json, epss.*, osv/).
    #[arg(long)]
    intel_dir: Option<PathBuf>,
    /// Force third-party engines on (they already run by default unless the
    /// config sets `external = false`).
    #[arg(long)]
    with_external: bool,
    /// Run only the built-in Rust scanners; skip semgrep, trivy, gitleaks, nmap
    /// and nuclei.
    #[arg(long, conflicts_with = "with_external")]
    no_external: bool,
    /// Commits inspected by git-history.
    #[arg(long, default_value_t = 1000)]
    git_depth: usize,
    /// Previous JSON report; findings already present are marked `baseline`.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Policy file (default: ./reddog.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Print a machine-readable summary on stdout (for CI and AI agents).
    #[arg(long)]
    json: bool,
    /// Suppress progress output on stderr.
    #[arg(short, long)]
    quiet: bool,
    #[arg(long, default_value_t = 256)]
    concurrency: usize,
    #[arg(long, default_value_t = 1500)]
    connect_timeout_ms: u64,
    /// Per external tool timeout in seconds.
    #[arg(long, default_value_t = 1800)]
    tool_timeout: u64,
    /// Upper bound on hosts after CIDR expansion.
    #[arg(long, default_value_t = 256)]
    max_hosts: usize,
    /// Also scan files ignored by .gitignore (e.g. build output for `binaries`).
    #[arg(long)]
    include_ignored: bool,
    /// Run `trivy rootfs` on SSH targets that have trivy installed.
    #[arg(long)]
    ssh_trivy: bool,
    /// Semgrep ruleset (repeatable). Default p/default.
    #[arg(long)]
    semgrep_config: Vec<String>,
    #[arg(long, default_value = "vulners,ssl-enum-ciphers")]
    nmap_scripts: String,
}

#[derive(Args)]
struct FindingsArgs {
    #[arg(long)]
    report: PathBuf,
    #[arg(long, value_enum, default_value = "low")]
    min_severity: Severity,
    #[arg(long)]
    scanner: Option<String>,
    /// Case-insensitive text filter over title, rule, location and CVE.
    #[arg(long)]
    grep: Option<String>,
    /// Only findings with this fix priority.
    #[arg(long, value_enum)]
    priority: Option<Priority>,
    /// Include findings that duplicate another one.
    #[arg(long)]
    include_duplicates: bool,
    /// Include suppressed and baseline findings.
    #[arg(long)]
    all: bool,
    #[arg(long, default_value_t = 50)]
    limit: usize,
    #[arg(long)]
    json: bool,
}

fn main() -> std::process::ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: cannot start runtime: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    match runtime.block_on(run(Cli::parse())) {
        Ok(code) => std::process::ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::from(ExitCode::Error as u8)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan(args) => scan(*args).await,
        Command::Rescan(args) => rescan(args).await,
        Command::Bench(args) => {
            let config = args
                .config
                .as_deref()
                .map(config::load)
                .transpose()?
                .unwrap_or_default();
            bench::run(args, &config).await
        }
        Command::Console(args) => {
            console::serve(args).await?;
            Ok(ExitCode::Ok)
        }
        Command::Web(args) => {
            console::serve_web(args).await?;
            Ok(ExitCode::Ok)
        }
        Command::SelfCheck {
            configs,
            expect_sha256,
            json,
        } => {
            let exp = expect_sha256.or_else(|| std::env::var("REDDOG_SELF_SHA256").ok());
            self_check::run(&configs, exp.as_deref(), json)
        }
        Command::Doctor { json } => {
            let report = doctor(DockerMode::Auto).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for d in &report {
                    let kind = if d.third_party { " (third-party)" } else { "" };
                    println!("{:<12} {:<5} {}{kind}", d.scanner, d.domain, d.engine);
                }
            }
            Ok(ExitCode::Ok)
        }
        Command::Scanners { json } => {
            let list = scanner_list();
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for s in list {
                    let kind = if s.third_party { " [third-party]" } else { "" };
                    println!("{:<12} {:<5} {}{kind}", s.id, s.domain, s.description);
                }
            }
            Ok(ExitCode::Ok)
        }
        Command::Findings(a) => {
            let rep = report::load(&a.report)?;
            let hits: Vec<_> = engine::query(
                &rep,
                &engine::Query {
                    min: a.min_severity,
                    scanner: a.scanner.as_deref(),
                    text: a.grep.as_deref(),
                    include_inactive: a.all,
                    priority: a.priority,
                    include_duplicates: a.include_duplicates,
                },
            )
            .into_iter()
            .take(a.limit)
            .collect();
            if a.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                for f in hits {
                    let priority = f
                        .triage
                        .as_ref()
                        .map(|t| t.priority.as_str())
                        .unwrap_or("-");
                    println!(
                        "{:<8} {:<6} {:<10} {}  {}",
                        f.severity.as_str(),
                        priority,
                        f.scanner,
                        f.title,
                        f.location
                    );
                }
            }
            Ok(ExitCode::Ok)
        }
        Command::Fix(args) => {
            let results = fix::run(&args)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in &results {
                    let action = match r.action {
                        fix::Action::Edited => "edited",
                        fix::Action::Command => "run",
                        fix::Action::Skipped => "skipped",
                    };
                    let extra = r.command.as_deref().unwrap_or(&r.detail);
                    eprintln!(
                        "{action:8} {} {} -> {} ({}): {extra}",
                        r.package, r.from, r.to, r.file
                    );
                }
                if results.is_empty() {
                    eprintln!("no upgrades with a recommended version in the report");
                }
            }
            Ok(ExitCode::Ok)
        }
        Command::AiReview(args) => {
            let results = ai_review::run(&args).await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in &results {
                    if let Some(p) = &r.prompt {
                        eprintln!("--- {} {} ---\n{p}", r.rule_id, r.location);
                    } else if let Some(v) = &r.review {
                        eprintln!(
                            "{:?}/{:?} {} {}: {}",
                            v.verdict, v.confidence, r.rule_id, r.location, v.rationale
                        );
                    } else if let Some(e) = &r.error {
                        eprintln!("error {} {}: {e}", r.rule_id, r.location);
                    }
                }
                if results.is_empty() {
                    eprintln!("no unreviewed sast/secrets/iac findings with a line in the report");
                }
            }
            Ok(ExitCode::Ok)
        }
        Command::Notify(args) => {
            notify::run(&args).await?;
            Ok(ExitCode::Ok)
        }
        Command::Vex {
            report: path,
            author,
            output,
        } => {
            let doc = serde_json::to_string_pretty(&vex::build(&report::load(&path)?, &author))?;
            match output {
                Some(o) => std::fs::write(&o, doc + "\n")?,
                None => println!("{doc}"),
            }
            Ok(ExitCode::Ok)
        }
        Command::Fleet(args) => fleet::run(&args),
        Command::Trend { reports, json } => {
            let t = trend::compute(trend::load_all(&reports)?);
            if json {
                println!("{}", serde_json::to_string_pretty(&t)?);
            } else {
                print!("{}", trend::render(&t));
            }
            Ok(ExitCode::Ok)
        }
        Command::Diff { base, head } => {
            let (b, h) = (report::load(&base)?, report::load(&head)?);
            println!("{}", serde_json::to_string_pretty(&engine::diff(&b, &h))?);
            Ok(ExitCode::Ok)
        }
        Command::CompareSbom {
            reference,
            candidate,
            candidate_report,
            identity_map,
        } => {
            println!(
                "{}",
                report::sbom_compare::compare_with_report(
                    &reference,
                    &candidate,
                    candidate_report.as_deref(),
                    identity_map.as_deref(),
                )?
            );
            Ok(ExitCode::Ok)
        }
        Command::Intel { action } => {
            run_intel(action).await?;
            Ok(ExitCode::Ok)
        }
    }
}

fn load_config(explicit: Option<&Path>) -> Result<Config> {
    match explicit {
        Some(p) => config::load(p),
        None if Path::new("reddog.toml").is_file() => config::load(Path::new("reddog.toml")),
        None => Ok(Config::default()),
    }
}

async fn run_intel(action: IntelCommand) -> Result<()> {
    match action {
        IntelCommand::Sync(a) => {
            let cfg = load_config(a.config.as_deref())?;
            let out_dir = intel::resolve_intel_dir(a.out.as_deref(), cfg.intel_dir.as_deref());
            let req = intel::sync::SyncRequest {
                out_dir: out_dir.clone(),
                paths: a.paths,
                sboms: a.sboms,
                reports: a.reports,
                osv_url: cfg
                    .osv_url
                    .unwrap_or_else(|| intel::DEFAULT_OSV_URL.to_string()),
                kev_url: cfg
                    .kev_url
                    .unwrap_or_else(|| intel::DEFAULT_KEV_URL.to_string()),
                epss_url: cfg
                    .epss_url
                    .unwrap_or_else(|| intel::DEFAULT_EPSS_URL.to_string()),
                skip_kev: a.skip_kev,
                skip_epss: a.skip_epss,
                skip_osv: a.skip_osv,
                osv_bulk: a.osv_ecosystems,
                osv_bulk_url: cfg
                    .osv_bulk_url
                    .unwrap_or_else(|| intel::bulk::DEFAULT_OSV_BULK_URL.to_string()),
            };
            let manifest = intel::sync::sync(req).await?;
            for w in &manifest.warnings {
                eprintln!("warning: {w}");
            }
            if a.json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                for b in &manifest.osv_bulk {
                    eprintln!("osv export {}: {} advisories", b.ecosystem, b.advisories);
                }
                eprintln!(
                    "synced intel to {} (kev={}, epss={}, osv_advisories={}, osv_queries={})",
                    out_dir.display(),
                    manifest.kev_entries,
                    manifest.epss_entries,
                    manifest.osv_advisories,
                    manifest.osv_queries
                );
            }
        }
        IntelCommand::Status {
            intel_dir,
            config,
            json,
        } => {
            let cfg = load_config(config.as_deref())?;
            let dir = intel::resolve_intel_dir(intel_dir.as_deref(), cfg.intel_dir.as_deref());
            let st = intel::sync::status(&dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("intel_dir:      {}", st.intel_dir);
                if let Some(m) = &st.manifest {
                    println!("synced_at:      {}", m.synced_at);
                }
                println!(
                    "kev:            {} ({} entries)",
                    if st.kev_present { "present" } else { "missing" },
                    st.kev_entries
                );
                println!(
                    "epss:           {} ({} entries)",
                    if st.epss_present {
                        "present"
                    } else {
                        "missing"
                    },
                    st.epss_entries
                );
                println!(
                    "osv:            {} ({} advisories)",
                    if st.osv_present { "present" } else { "missing" },
                    st.osv_advisories
                );
            }
        }
    }
    Ok(())
}

fn prompt_mode() -> Result<Mode> {
    eprintln!("เลือกประเภทการสแกน / Select scan type:");
    eprintln!("  1) เครื่อง (host)        — network services, TLS, web, SSH audit");
    eprintln!("  2) Source code (code)    — secrets, SAST, dependencies, IaC");
    eprintln!("  3) ทั้งหมด (all)");
    eprintln!("  4) Network (network)    — local interfaces and routes");
    eprint!("> ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(match line.trim() {
        "1" | "host" => Mode::Host,
        "2" | "code" => Mode::Code,
        "3" | "all" => Mode::All,
        "4" | "network" => Mode::Network,
        other => bail!("unknown choice `{other}`"),
    })
}

fn read_targets_file(p: &Path) -> Result<Vec<String>> {
    let raw = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    Ok(raw
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

async fn rescan(a: RescanArgs) -> Result<ExitCode> {
    let cfg = load_config(a.config.as_deref())?;
    let mut req = ScanRequest::defaults(Mode::Code);
    req.sboms = a.sboms;
    req.distribution = a.distribution;
    req.no_external = true;
    req.only = vec![ScannerId::Deps, ScannerId::License];
    req.baseline = a.baseline;
    req.out_dir = a.out;
    req.formats = a.formats;
    req.fail_on = a.fail_on.or(cfg.fail_on);
    req.fail_on_kev = a.fail_on_kev;
    req.offline = a.offline || cfg.offline;
    req.intel_dir = a.intel_dir;
    req.distribution = a.distribution;
    req.quiet = a.quiet;

    let out = engine::execute(req, &cfg).await?;
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&engine::agent_summary(&out, 25))?
        );
    }
    if !a.quiet {
        eprintln!("{}", report::console_summary(&out.report));
        for p in &out.written {
            eprintln!("report: {}", p.display());
        }
        if out.gate.failed {
            eprintln!(
                "gate: FAILED (active findings at or above {})",
                out.gate.fail_on.map(|s| s.as_str()).unwrap_or("-")
            );
        }
    }
    Ok(out.exit_code())
}

async fn scan(a: ScanArgs) -> Result<ExitCode> {
    let cfg = load_config(a.config.as_deref())?;
    let mode = match (a.mode, cfg.mode.as_deref()) {
        (Some(m), _) => m,
        (None, Some(m)) => <Mode as clap::ValueEnum>::from_str(m, true)
            .map_err(|e| anyhow::anyhow!("reddog.toml mode: {e}"))?,
        (None, None) if std::io::stdin().is_terminal() && !a.json => prompt_mode()?,
        (None, None) => bail!("--mode is required (all, code, host or network)"),
    };

    if mode == Mode::Network
        && (!a.targets.is_empty()
            || a.targets_file.is_some()
            || !a.ssh.is_empty()
            || a.ports.is_some()
            || !a.paths.is_empty()
            || !a.images.is_empty()
            || !a.image_archives.is_empty()
            || !a.sboms.is_empty())
    {
        bail!("network mode reads the local machine and takes no scan targets or paths");
    }
    if mode == Mode::Network && a.only.iter().any(|id| !mode.includes(id.domain())) {
        bail!("network mode supports only the network-inventory scanner");
    }

    let mut req = ScanRequest::defaults(mode);
    req.paths = if !a.paths.is_empty() {
        a.paths
    } else if !cfg.paths.is_empty() {
        cfg.paths.iter().map(PathBuf::from).collect()
    } else if a.images.is_empty()
        && a.image_archives.is_empty()
        && a.sboms.is_empty()
        && cfg.container_images.is_empty()
    {
        vec![PathBuf::from(".")]
    } else {
        // Image-only scans must not silently include the working directory.
        Vec::new()
    };
    req.targets = if mode == Mode::Network {
        Vec::new()
    } else if a.targets.is_empty() {
        cfg.targets.clone()
    } else {
        a.targets
    };
    if let Some(f) = &a.targets_file {
        req.targets.extend(read_targets_file(f)?);
    }
    req.ssh = if mode == Mode::Network {
        Vec::new()
    } else if a.ssh.is_empty() {
        cfg.ssh.clone()
    } else {
        a.ssh
    };
    req.images = if a.images.is_empty() {
        cfg.container_images.clone()
    } else {
        a.images
    };
    req.image_archives = a.image_archives;
    req.sboms = a.sboms;
    req.sbom_format = a.sbom_format;
    req.ports = a
        .ports
        .or(cfg.ports.clone())
        .unwrap_or_else(|| "top".into());
    req.authorized = a.authorized;
    req.only = a.only;
    req.skip = a.skip;
    req.docker = a.docker;
    req.out_dir = a.out_dir;
    req.formats = a.format;
    req.fail_on = a.fail_on.or(cfg.fail_on);
    req.strict = a.strict;
    req.fail_on_kev = a.fail_on_kev;
    req.offline = a.offline;
    req.intel_dir = a.intel_dir;
    req.with_external = a.with_external;
    req.no_external = a.no_external;
    req.git_depth = a.git_depth;
    req.baseline = a.baseline;
    req.quiet = a.quiet;
    req.concurrency = a.concurrency;
    req.connect_timeout = Duration::from_millis(a.connect_timeout_ms);
    req.tool_timeout = Duration::from_secs(a.tool_timeout);
    req.max_hosts = a.max_hosts;
    req.include_ignored = a.include_ignored;
    req.ssh_trivy = a.ssh_trivy;
    if !a.semgrep_config.is_empty() {
        req.semgrep_config = a.semgrep_config;
    }
    req.nmap_scripts = a.nmap_scripts;

    let json = a.json;
    let quiet = req.quiet;
    let out = engine::execute(req, &cfg).await?;
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&engine::agent_summary(&out, 25))?
        );
    }
    if !quiet {
        eprintln!("{}", report::console_summary(&out.report));
        for p in &out.written {
            eprintln!("report: {}", p.display());
        }
        if out.gate.failed {
            eprintln!(
                "gate: FAILED (active findings at or above {})",
                out.gate.fail_on.map(|s| s.as_str()).unwrap_or("-")
            );
        }
    }
    Ok(out.exit_code())
}

#[derive(Serialize)]
pub struct ScannerInfo {
    pub id: &'static str,
    pub domain: &'static str,
    pub description: &'static str,
    pub external_tool: Option<&'static str>,
    /// Third-party engine that runs by default (disable with `--no-external`).
    pub third_party: bool,
}

pub fn scanner_list() -> Vec<ScannerInfo> {
    ScannerId::ALL
        .into_iter()
        .map(|s| ScannerInfo {
            id: s.name(),
            domain: match s.domain() {
                scanners::Domain::Code => "code",
                scanners::Domain::Host => "host",
                scanners::Domain::Network => "network",
            },
            description: s.description(),
            external_tool: s.external_tool(),
            third_party: s.is_external(),
        })
        .collect()
}

#[derive(Serialize)]
pub struct DoctorLine {
    pub scanner: &'static str,
    pub domain: &'static str,
    pub available: bool,
    pub engine: String,
    pub third_party: bool,
}

pub async fn doctor(mode: DockerMode) -> Vec<DoctorLine> {
    let images = config::Images::default();
    let mut out = Vec::new();
    for info in scanner_list() {
        let (available, engine) = match info.external_tool {
            None if info.id == ScannerId::NetworkInventory.name() => {
                (scanners::network::available(), "local-os".into())
            }
            None => (true, "builtin".to_string()),
            Some("ssh") => match runner::which("ssh") {
                Some(p) => (true, format!("native:{}", p.display())),
                None => (false, "`ssh` client not found".into()),
            },
            Some(bin) => {
                let image = match bin {
                    "semgrep" => images.semgrep.clone(),
                    "trivy" => images.trivy.clone(),
                    "gitleaks" => images.gitleaks.clone(),
                    "nmap" => images.nmap.clone(),
                    _ => images.nuclei.clone(),
                };
                let tool = runner::Tool {
                    binary: bin,
                    image,
                    entrypoint: None,
                };
                match runner::resolve(&tool, mode).await {
                    Ok(e) => (true, e.label()),
                    Err(why) => (false, why),
                }
            }
        };
        out.push(DoctorLine {
            scanner: info.id,
            domain: info.domain,
            available,
            engine,
            third_party: info.third_party,
        });
    }
    out
}
