//! Read local network configuration through operating system utilities.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::Command;
use tokio::time::timeout;

use super::{Outcome, ScanContext, ScanError, ScanResult};

struct Query {
    name: &'static str,
    program: &'static str,
    args: &'static [&'static str],
}

const QUERIES: &[Query] = match std::env::consts::OS.as_bytes() {
    b"windows" => &[
        Query {
            name: "interfaces",
            program: "ipconfig.exe",
            args: &["/all"],
        },
        Query {
            name: "routes",
            program: "route.exe",
            args: &["print"],
        },
    ],
    b"linux" => &[
        Query {
            name: "interfaces",
            program: "ip",
            args: &["-j", "address", "show"],
        },
        Query {
            name: "ipv4_routes",
            program: "ip",
            args: &["-j", "-4", "route", "show", "table", "all"],
        },
        Query {
            name: "ipv6_routes",
            program: "ip",
            args: &["-j", "-6", "route", "show", "table", "all"],
        },
    ],
    b"macos" => &[
        Query {
            name: "interfaces",
            program: "ifconfig",
            args: &["-a"],
        },
        Query {
            name: "routes",
            program: "netstat",
            args: &["-rn"],
        },
    ],
    _ => &[],
};

pub fn available() -> bool {
    !QUERIES.is_empty()
        && QUERIES
            .iter()
            .all(|query| executable(query.program).is_some())
}

fn executable(program: &str) -> Option<PathBuf> {
    if cfg!(windows) {
        let path = PathBuf::from(std::env::var_os("SystemRoot")?)
            .join("System32")
            .join(program);
        return path.is_file().then_some(path);
    }
    crate::runner::which(program)
}

async fn collect(query: &Query, limit: Duration) -> Result<String> {
    let executable =
        executable(query.program).with_context(|| format!("{} was not found", query.program))?;
    let output = timeout(
        limit,
        Command::new(executable)
            .args(query.args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("network inventory query timed out")??;
    if !output.status.success() {
        bail!("{} exited with {}", query.program, output.status);
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub async fn inventory(ctx: &ScanContext) -> ScanResult {
    if QUERIES.is_empty() {
        return Err(ScanError::Skip(
            "local network inventory is unsupported on this OS".into(),
        ));
    }
    let mut data = BTreeMap::new();
    let mut outcome = Outcome::new("local-os", Vec::new());
    let limit = ctx.tool_timeout.min(Duration::from_secs(15));
    for query in QUERIES {
        match collect(query, limit).await {
            Ok(output) => {
                data.insert(query.name, output);
            }
            Err(error) => outcome.errors.push(format!("{}: {error:#}", query.name)),
        }
    }
    if data.is_empty() {
        return Err(anyhow::anyhow!(outcome.errors.join("; ")).into());
    }
    std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
    let path = ctx.artifact_dir.join("network-inventory.json");
    let doc =
        serde_json::json!({"scope": "local", "os": std::env::consts::OS, "configuration": data});
    let bytes = serde_json::to_vec_pretty(&doc).map_err(anyhow::Error::from)?;
    std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
    outcome.artifacts.push(path);
    Ok(outcome)
}
