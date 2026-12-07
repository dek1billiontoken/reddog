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
    /// Kernel files read instead when `program` is missing or fails (minimal
    /// Linux images often ship without iproute2). Raw text, read-only.
    fallback: &'static [&'static str],
}

const QUERIES: &[Query] = match std::env::consts::OS.as_bytes() {
    b"windows" => &[
        Query {
            name: "interfaces",
            program: "ipconfig.exe",
            args: &["/all"],
            fallback: &[],
        },
        Query {
            name: "routes",
            program: "route.exe",
            args: &["print"],
            fallback: &[],
        },
    ],
    b"linux" => &[
        Query {
            name: "interfaces",
            program: "ip",
            args: &["-j", "address", "show"],
            fallback: &["/proc/net/dev", "/proc/net/if_inet6", "/proc/net/fib_trie"],
        },
        Query {
            name: "ipv4_routes",
            program: "ip",
            args: &["-j", "-4", "route", "show", "table", "all"],
            fallback: &["/proc/net/route"],
        },
        Query {
            name: "ipv6_routes",
            program: "ip",
            args: &["-j", "-6", "route", "show", "table", "all"],
            fallback: &["/proc/net/ipv6_route"],
        },
    ],
    b"macos" => &[
        Query {
            name: "interfaces",
            program: "ifconfig",
            args: &["-a"],
            fallback: &[],
        },
        Query {
            name: "routes",
            program: "netstat",
            args: &["-rn"],
            fallback: &[],
        },
    ],
    _ => &[],
};

pub fn available() -> bool {
    !QUERIES.is_empty()
        && QUERIES.iter().all(|query| {
            executable(query.program).is_some()
                || query
                    .fallback
                    .iter()
                    .any(|f| std::path::Path::new(f).is_file())
        })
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

/// Concatenate the readable fallback files, each under a `== path` header.
fn read_fallback(query: &Query) -> Result<String> {
    let mut out = String::new();
    for path in query.fallback {
        if let Ok(text) = std::fs::read_to_string(path) {
            out.push_str(&format!("== {path}\n{}\n", text.trim_end()));
        }
    }
    if out.is_empty() {
        bail!("none of {} is readable", query.fallback.join(", "));
    }
    Ok(out.trim_end().to_owned())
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
    let mut sources = BTreeMap::new();
    let mut outcome = Outcome::new("local-os", Vec::new());
    let limit = ctx.tool_timeout.min(Duration::from_secs(15));
    for query in QUERIES {
        match collect(query, limit).await {
            Ok(output) => {
                data.insert(query.name, output);
                sources.insert(query.name, query.program.to_string());
            }
            Err(error) if !query.fallback.is_empty() => match read_fallback(query) {
                // Not an error: the data is complete, only its source differs.
                Ok(output) => {
                    data.insert(query.name, output);
                    sources.insert(query.name, query.fallback.join(" "));
                    outcome.engine = "local-os (procfs)".into();
                }
                Err(fallback) => outcome
                    .errors
                    .push(format!("{}: {error:#}; {fallback:#}", query.name)),
            },
            Err(error) => outcome.errors.push(format!("{}: {error:#}", query.name)),
        }
    }
    if data.is_empty() {
        return Err(anyhow::anyhow!(outcome.errors.join("; ")).into());
    }
    std::fs::create_dir_all(&ctx.artifact_dir).map_err(anyhow::Error::from)?;
    let path = ctx.artifact_dir.join("network-inventory.json");
    let doc = serde_json::json!({"scope": "local", "os": std::env::consts::OS, "sources": sources, "configuration": data});
    let bytes = serde_json::to_vec_pretty(&doc).map_err(anyhow::Error::from)?;
    std::fs::write(&path, bytes).map_err(anyhow::Error::from)?;
    outcome.artifacts.push(path);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_reads_files_and_reports_missing_ones() {
        let dir = std::env::temp_dir().join(format!("reddog-net-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("route");
        std::fs::write(&file, "Iface\tDestination\neth0\t00000000\n").unwrap();
        let path: &'static str = Box::leak(file.to_string_lossy().into_owned().into_boxed_str());
        let ok = Query {
            name: "r",
            program: "missing-ip",
            args: &[],
            fallback: Box::leak(vec![path].into_boxed_slice()),
        };
        let text = read_fallback(&ok).unwrap();
        assert!(text.starts_with(&format!("== {path}")));
        assert!(text.contains("eth0"));
        let none = Query {
            name: "r",
            program: "missing-ip",
            args: &[],
            fallback: &["/nonexistent/reddog"],
        };
        assert!(read_fallback(&none).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
