//! Scan options and report tools for `reddog console`, so the page offers
//! what the CLI does. Pure functions; `console.rs` does the HTTP.
//!
//! The console never widens what was authorized when it started: the source
//! directory is fixed, and host targets must come from the `--target` list
//! given on the command line.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::engine::ScanRequest;
use crate::model::{Report, Severity};
use crate::runner::DockerMode;
use crate::scanners::{Domain, Mode, SbomFormat, ScannerId};

/// What the page sends to `POST /api/scan`. Every field is optional; missing
/// fields keep the console defaults (code mode, offline, built-in scanners).
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanOptions {
    pub mode: Option<String>,
    pub only: Vec<String>,
    pub skip: Vec<String>,
    pub targets: Vec<String>,
    pub ports: Option<String>,
    pub fail_on: Option<Severity>,
    pub fail_on_kev: bool,
    /// Fetch vulnerability intelligence (OSV, KEV, EPSS) over the network.
    pub online: bool,
    /// Run third-party engines (Semgrep, Trivy, Gitleaks, nmap, Nuclei).
    pub external: bool,
    pub include_ignored: bool,
    pub git_depth: Option<usize>,
    pub sbom_format: Option<SbomFormat>,
    /// Scan id of a saved report to use as the baseline.
    pub baseline: Option<String>,
}

/// Console session as started from the command line.
pub struct Session {
    pub path: PathBuf,
    pub targets: Vec<String>,
    pub out_dir: PathBuf,
}

fn parse_scanner(name: &str) -> Result<ScannerId> {
    ScannerId::ALL
        .into_iter()
        .find(|s| s.name() == name)
        .with_context(|| format!("unknown scanner {name:?}"))
}

/// Report directories are named by scan id: `20261208T032714Z-a1f0df`.
pub fn valid_scan_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn report_path(out_dir: &Path, id: &str) -> Result<PathBuf> {
    if !valid_scan_id(id) {
        bail!("invalid report id");
    }
    let p = out_dir.join(id).join("reddog-report.json");
    if !p.is_file() {
        bail!("no saved report {id}");
    }
    Ok(p)
}

pub fn build_request(session: &Session, opts: &ScanOptions) -> Result<ScanRequest> {
    let mode = match opts.mode.as_deref().unwrap_or("code") {
        "code" => Mode::Code,
        "host" => Mode::Host,
        "network" => Mode::Network,
        "all" => Mode::All,
        other => bail!("unknown mode {other:?}"),
    };
    let mut r = ScanRequest::defaults(mode);
    r.authorized = true;
    r.quiet = true;
    r.out_dir = session.out_dir.clone();
    if matches!(mode, Mode::Code | Mode::All) {
        r.paths = vec![session.path.clone()];
    }
    if matches!(mode, Mode::Host | Mode::All) {
        if opts.targets.is_empty() {
            bail!("choose at least one host target");
        }
        for t in &opts.targets {
            if !session.targets.contains(t) {
                bail!("target {t:?} was not authorized when the console started (--target)");
            }
        }
        r.targets = opts.targets.clone();
    } else if !opts.targets.is_empty() {
        bail!("targets apply to host and all modes only");
    }
    if let Some(p) = &opts.ports {
        r.ports = p.clone();
    }
    r.only = opts
        .only
        .iter()
        .map(|s| parse_scanner(s))
        .collect::<Result<_>>()?;
    r.skip = opts
        .skip
        .iter()
        .map(|s| parse_scanner(s))
        .collect::<Result<_>>()?;
    r.offline = !opts.online;
    if opts.external {
        r.docker = DockerMode::Auto;
    } else {
        r.no_external = true;
        r.docker = DockerMode::Never;
    }
    r.fail_on = opts.fail_on;
    r.fail_on_kev = opts.fail_on_kev;
    r.include_ignored = opts.include_ignored;
    if let Some(d) = opts.git_depth {
        if d > 100_000 {
            bail!("git depth too large");
        }
        r.git_depth = d;
    }
    if let Some(f) = opts.sbom_format {
        r.sbom_format = f;
    }
    if let Some(id) = &opts.baseline {
        r.baseline = Some(report_path(&session.out_dir, id)?);
    }
    Ok(r)
}

fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:,=@".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// The `reddog scan` command line that runs the same scan.
pub fn cli_command(session: &Session, opts: &ScanOptions) -> String {
    let mode = opts.mode.as_deref().unwrap_or("code");
    let mut a: Vec<String> = vec!["reddog".into(), "scan".into(), "-m".into(), mode.into()];
    if matches!(mode, "code" | "all") {
        a.extend(["-p".into(), quote(&session.path.to_string_lossy())]);
    }
    for t in &opts.targets {
        a.extend(["-t".into(), quote(t)]);
    }
    if matches!(mode, "host" | "all") {
        a.push("--authorized".into());
        if let Some(p) = &opts.ports {
            a.extend(["--ports".into(), quote(p)]);
        }
    }
    if !opts.only.is_empty() {
        a.extend(["--only".into(), quote(&opts.only.join(","))]);
    }
    if !opts.skip.is_empty() {
        a.extend(["--skip".into(), quote(&opts.skip.join(","))]);
    }
    if !opts.online {
        a.push("--offline".into());
    }
    if !opts.external {
        a.push("--no-external".into());
    }
    if let Some(s) = opts.fail_on {
        a.extend(["--fail-on".into(), s.as_str().into()]);
    }
    if opts.fail_on_kev {
        a.push("--fail-on-kev".into());
    }
    if opts.include_ignored {
        a.push("--include-ignored".into());
    }
    if let Some(d) = opts.git_depth {
        a.extend(["--git-depth".into(), d.to_string()]);
    }
    if opts.sbom_format == Some(SbomFormat::SpdxJson) {
        a.extend(["--sbom-format".into(), "spdx-json".into()]);
    }
    if let Some(id) = &opts.baseline {
        a.extend([
            "--baseline".into(),
            quote(
                &session
                    .out_dir
                    .join(id)
                    .join("reddog-report.json")
                    .to_string_lossy(),
            ),
        ]);
    }
    a.extend(["-o".into(), quote(&session.out_dir.to_string_lossy())]);
    a.join(" ")
}

/// Scanners the page can offer, with the domain each belongs to.
pub fn scanners() -> Vec<Value> {
    ScannerId::ALL
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name(),
                "domain": match s.domain() { Domain::Code => "code", Domain::Host => "host", Domain::Network => "network" },
                "description": s.description(),
                "third_party": s.is_external(),
            })
        })
        .collect()
}

/// Saved reports in the output directory, newest first.
pub fn list_reports(out_dir: &Path) -> Vec<Value> {
    let mut v: Vec<(String, Value)> = std::fs::read_dir(out_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().to_string();
            if !valid_scan_id(&id) {
                return None;
            }
            let r = crate::report::load(&e.path().join("reddog-report.json")).ok()?;
            Some((
                r.finished_at.to_rfc3339(),
                json!({
                    "id": id,
                    "mode": r.mode,
                    "finished_at": r.finished_at,
                    "targets": r.targets,
                    "active": r.summary.active,
                    "by_severity": r.summary.by_severity,
                    "gate_failed": r.gate.as_ref().is_some_and(|g| g.failed),
                }),
            ))
        })
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().map(|(_, j)| j).collect()
}

pub fn load(out_dir: &Path, id: &str) -> Result<Report> {
    crate::report::load(&report_path(out_dir, id)?)
}

/// Split `a=1&b=2` into pairs; values are scan ids, so no percent-decoding.
pub fn query(path: &str) -> (&str, Vec<(&str, &str)>) {
    match path.split_once('?') {
        Some((p, q)) => (
            p,
            q.split('&').filter_map(|kv| kv.split_once('=')).collect(),
        ),
        None => (path, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session {
            path: PathBuf::from("/src/app"),
            targets: vec!["10.0.0.5".into(), "web.internal".into()],
            out_dir: PathBuf::from("/tmp/rr"),
        }
    }

    #[test]
    fn defaults_match_the_safe_console() {
        let r = build_request(&session(), &ScanOptions::default()).unwrap();
        assert_eq!(r.mode, Mode::Code);
        assert!(r.offline && r.no_external && r.authorized);
        assert_eq!(r.paths, vec![PathBuf::from("/src/app")]);
        assert_eq!(
            cli_command(&session(), &ScanOptions::default()),
            "reddog scan -m code -p /src/app --offline --no-external -o /tmp/rr"
        );
    }

    #[test]
    fn options_map_to_the_request_and_command() {
        let o: ScanOptions = serde_json::from_value(json!({
            "mode": "all", "targets": ["10.0.0.5"], "ports": "22,443",
            "only": ["secrets", "ports"], "online": true, "external": true,
            "fail_on": "high", "fail_on_kev": true, "git_depth": 50, "sbom_format": "spdx-json"
        }))
        .unwrap();
        let r = build_request(&session(), &o).unwrap();
        assert_eq!(r.targets, ["10.0.0.5"]);
        assert_eq!(r.only, [ScannerId::Secrets, ScannerId::Ports]);
        assert!(!r.offline && !r.no_external);
        assert_eq!(r.fail_on, Some(Severity::High));
        assert_eq!(r.git_depth, 50);
        let c = cli_command(&session(), &o);
        assert!(
            c.contains("-t 10.0.0.5 --authorized --ports 22,443 --only secrets,ports"),
            "{c}"
        );
        assert!(c.contains("--fail-on high --fail-on-kev --git-depth 50 --sbom-format spdx-json"));
        assert!(!c.contains("--offline"));
    }

    #[test]
    fn never_widens_authorization() {
        let bad =
            |v: Value| build_request(&session(), &serde_json::from_value(v).unwrap()).is_err();
        assert!(bad(json!({"mode": "host", "targets": ["8.8.8.8"]})));
        assert!(bad(json!({"mode": "host"})));
        assert!(bad(json!({"targets": ["10.0.0.5"]})));
        assert!(bad(json!({"only": ["nope"]})));
        assert!(bad(json!({"baseline": "../../etc"})));
        assert!(serde_json::from_value::<ScanOptions>(json!({"paths": ["/"]})).is_err());
        assert!(!valid_scan_id("a/b") && !valid_scan_id(".."));
    }

    #[test]
    fn quotes_shell_metacharacters() {
        assert_eq!(quote("/a b/c"), "'/a b/c'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("22,80"), "22,80");
    }

    #[test]
    fn parses_query() {
        assert_eq!(
            query("/api/diff?base=a&head=b"),
            ("/api/diff", vec![("base", "a"), ("head", "b")])
        );
        assert_eq!(query("/api/reports"), ("/api/reports", vec![]));
    }
}
