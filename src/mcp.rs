//! Minimal MCP server (JSON-RPC 2.0 over newline-delimited stdio) so AI
//! agents can drive reddog. stdout carries protocol messages only; all
//! diagnostics go to stderr.
//!
//! Deliberately no generic "run shell command" tool: agents get task-level,
//! validated operations, and host scans still require `authorized: true` and
//! honour the REDDOG_ALLOWED_NETWORKS / allowed_networks scope guardrail.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::config::{self, Config};
use crate::engine::{self, CompactFinding, ScanRequest};
use crate::model::Severity;
use crate::report;
use crate::runner::DockerMode;
use crate::scanners::{Mode, ScannerId};

const PROTOCOL_VERSION: &str = "2025-06-18";

pub async fn serve() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    eprintln!("[reddog-mcp] ready on stdio");
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(msg).await,
            Err(e) => Some(error_response(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            )),
        };
        if let Some(resp) = response {
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            stdout.write_all(&out).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

async fn handle(msg: Value) -> Option<Value> {
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // Notifications carry no id and must not be answered.
    let id = msg.get("id").cloned()?;
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_VERSION);
            Ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "reddog", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Vulnerability assessment. Call reddog_doctor first to see which scanners \
                    are available. reddog_scan mode=code needs paths; mode=host needs targets or ssh and \
                    authorized=true (only for systems the user has permission to test). Use \
                    reddog_findings to page through a saved report instead of re-scanning."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            Ok(match call_tool(name, args).await {
                Ok(text) => {
                    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                }
                Err(e) => {
                    json!({ "content": [{ "type": "text", "text": format!("error: {e:#}") }], "isError": true })
                }
            })
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err((code, m)) => error_response(id, code, &m),
    })
}

fn tool_definitions() -> Value {
    let scanner_names: Vec<&str> = ScannerId::ALL.iter().map(|s| s.name()).collect();
    let severities = ["info", "low", "medium", "high", "critical"];
    json!([
        {
            "name": "reddog_scan",
            "description": "Run a vulnerability assessment and write JSON/SARIF/HTML reports. \
                mode=code scans source directories (secrets, SAST, dependency CVEs, IaC). \
                mode=host scans machines (ports, TLS, web headers, nmap CVEs, nuclei, SSH audit) and \
                requires authorized=true. mode=all does both. Returns a compact summary with report paths.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["host", "code", "all"] },
                    "paths": { "type": "array", "items": { "type": "string" }, "description": "Source directories (code/all)." },
                    "targets": { "type": "array", "items": { "type": "string" }, "description": "IPs, CIDRs or hostnames (host/all)." },
                    "ssh": { "type": "array", "items": { "type": "string" }, "description": "[user@]host[:port] for credentialed audit (key auth)." },
                    "images": { "type": "array", "items": { "type": "string" }, "description": "Container images (registry/name:tag) to scan for CVEs, secrets and licenses (code/all)." },
                    "sbom_format": { "type": "string", "enum": ["cyclonedx", "spdx-json"], "description": "SBOM format written to the report directory. Default cyclonedx." },
                    "ports": { "type": "string", "description": "top | all | 22,80,8000-8100. Default top." },
                    "authorized": { "type": "boolean", "description": "Must be true for host scans: the user confirmed permission to test these systems." },
                    "only": { "type": "array", "items": { "type": "string", "enum": scanner_names } },
                    "skip": { "type": "array", "items": { "type": "string", "enum": scanner_names } },
                    "fail_on": { "type": "string", "enum": severities },
                    "fail_on_kev": { "type": "boolean", "description": "Gate (exit 2) when an active finding's CVE is in CISA KEV." },
                    "offline": { "type": "boolean", "description": "No OSV/KEV/EPSS lookups; deps scanner is skipped." },
                    "with_external": { "type": "boolean", "description": "Also run third-party engines (semgrep, trivy-*, gitleaks, nmap, nuclei). Off by default." },
                    "docker": { "type": "string", "enum": ["auto", "always", "never"] },
                    "out_dir": { "type": "string", "description": "Default ./reddog-reports" },
                    "baseline": { "type": "string", "description": "Previous JSON report to mark known findings." },
                    "config": { "type": "string", "description": "Path to reddog.toml policy." }
                },
                "required": ["mode"]
            }
        },
        {
            "name": "reddog_findings",
            "description": "Query findings from a saved reddog JSON report without re-scanning.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "report": { "type": "string", "description": "Path to reddog-report.json" },
                    "min_severity": { "type": "string", "enum": severities, "default": "medium" },
                    "scanner": { "type": "string", "enum": scanner_names },
                    "grep": { "type": "string", "description": "Text filter over title, rule, location, CVE." },
                    "limit": { "type": "integer", "default": 30, "minimum": 1, "maximum": 500 },
                    "detail": { "type": "string", "enum": ["concise", "full"], "default": "concise" }
                },
                "required": ["report"]
            }
        },
        {
            "name": "reddog_diff",
            "description": "Compare two reddog JSON reports and list new and fixed findings (verify remediation).",
            "inputSchema": {
                "type": "object",
                "properties": { "base": { "type": "string" }, "head": { "type": "string" } },
                "required": ["base", "head"]
            }
        },
        {
            "name": "reddog_doctor",
            "description": "List scanners and whether each can run here (built-in, local binary, or Docker image).",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanParams {
    mode: Mode,
    #[serde(default)]
    paths: Vec<PathBuf>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    ssh: Vec<String>,
    #[serde(default)]
    images: Vec<String>,
    sbom_format: Option<crate::scanners::SbomFormat>,
    ports: Option<String>,
    #[serde(default)]
    authorized: bool,
    #[serde(default)]
    only: Vec<ScannerId>,
    #[serde(default)]
    skip: Vec<ScannerId>,
    fail_on: Option<Severity>,
    #[serde(default)]
    fail_on_kev: bool,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    with_external: bool,
    docker: Option<String>,
    out_dir: Option<PathBuf>,
    baseline: Option<PathBuf>,
    config: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingsParams {
    report: PathBuf,
    min_severity: Option<Severity>,
    scanner: Option<String>,
    grep: Option<String>,
    limit: Option<usize>,
    detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffParams {
    base: PathBuf,
    head: PathBuf,
}

fn parse<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T> {
    serde_json::from_value(args).context("invalid arguments")
}

fn load_cfg(p: Option<&Path>) -> Result<Config> {
    match p {
        Some(p) => config::load(p),
        None if Path::new("reddog.toml").is_file() => config::load(Path::new("reddog.toml")),
        None => Ok(Config::default()),
    }
}

async fn call_tool(name: &str, args: Value) -> Result<String> {
    match name {
        "reddog_scan" => {
            let p: ScanParams = parse(args)?;
            let cfg = load_cfg(p.config.as_deref())?;
            let mut req = ScanRequest::defaults(p.mode);
            req.paths = p.paths;
            req.targets = p.targets;
            req.ssh = p.ssh;
            req.images = p.images;
            if let Some(f) = p.sbom_format {
                req.sbom_format = f;
            }
            if let Some(ports) = p.ports {
                req.ports = ports;
            }
            req.authorized = p.authorized;
            req.only = p.only;
            req.skip = p.skip;
            req.fail_on = p.fail_on.or(cfg.fail_on);
            req.fail_on_kev = p.fail_on_kev;
            req.offline = p.offline;
            req.with_external = p.with_external;
            req.docker = match p.docker.as_deref() {
                None | Some("auto") => DockerMode::Auto,
                Some("always") => DockerMode::Always,
                Some("never") => DockerMode::Never,
                Some(o) => return Err(anyhow!("invalid docker mode `{o}`")),
            };
            if let Some(o) = p.out_dir {
                req.out_dir = o;
            }
            req.baseline = p.baseline;
            req.quiet = true;
            let out = engine::execute(req, &cfg).await?;
            Ok(serde_json::to_string_pretty(&engine::agent_summary(
                &out, 25,
            ))?)
        }
        "reddog_findings" => {
            let p: FindingsParams = parse(args)?;
            let rep = report::load(&p.report)?;
            let limit = p.limit.unwrap_or(30).clamp(1, 500);
            let hits = engine::query(
                &rep,
                p.min_severity.unwrap_or(Severity::Medium),
                p.scanner.as_deref(),
                p.grep.as_deref(),
                false,
            );
            let total = hits.len();
            let shown: Vec<_> = hits.into_iter().take(limit).collect();
            let body = if p.detail.as_deref() == Some("full") {
                serde_json::to_value(&shown)?
            } else {
                serde_json::to_value(
                    shown
                        .iter()
                        .map(|f| CompactFinding::from(f))
                        .collect::<Vec<_>>(),
                )?
            };
            Ok(serde_json::to_string_pretty(
                &json!({ "total": total, "shown": body.as_array().map(Vec::len), "findings": body }),
            )?)
        }
        "reddog_diff" => {
            let p: DiffParams = parse(args)?;
            let (b, h) = (report::load(&p.base)?, report::load(&p.head)?);
            Ok(serde_json::to_string_pretty(&engine::diff(&b, &h))?)
        }
        "reddog_doctor" => Ok(serde_json::to_string_pretty(
            &crate::doctor(DockerMode::Auto).await,
        )?),
        other => Err(anyhow!("unknown tool `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn protocol_basics() {
        let init = handle(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}))
            .await
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(
            handle(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .await
                .is_none()
        );
        let list = handle(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .await
            .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
        let missing = handle(json!({"jsonrpc":"2.0","id":3,"method":"nope"}))
            .await
            .unwrap();
        assert_eq!(missing["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn host_scan_requires_authorization() {
        let r = handle(json!({"jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"reddog_scan","arguments":{"mode":"host","targets":["127.0.0.1"]}}}))
        .await
        .unwrap();
        assert_eq!(r["result"]["isError"], true);
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("authorized")
        );
    }

    #[tokio::test]
    async fn rejects_unknown_arguments() {
        let r = handle(json!({"jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"reddog_scan","arguments":{"mode":"code","shell":"rm -rf /"}}}))
        .await
        .unwrap();
        assert_eq!(r["result"]["isError"], true);
    }
}
