//! Executes third-party scanners either from PATH or from a pinned Docker image.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::OnceCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DockerMode {
    /// Use the local binary when installed, otherwise the pinned Docker image.
    Auto,
    /// Always use the pinned Docker image (reproducible scanner versions).
    Always,
    /// Never use Docker; scanners without a local binary are skipped.
    Never,
}

#[derive(Debug, Clone)]
pub struct Tool {
    pub binary: &'static str,
    pub image: String,
    /// Entrypoint override when the image has no usable default entrypoint.
    pub entrypoint: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub enum Engine {
    Native(PathBuf),
    Docker {
        image: String,
        entrypoint: Option<&'static str>,
    },
}

impl Engine {
    pub fn label(&self) -> String {
        match self {
            Engine::Native(p) => format!("native:{}", p.display()),
            Engine::Docker { image, .. } => format!("docker:{image}"),
        }
    }
}

static DOCKER_OK: OnceCell<bool> = OnceCell::const_new();

pub async fn docker_available() -> bool {
    *DOCKER_OK
        .get_or_init(|| async {
            let probe = Command::new("docker")
                // `docker info` exits 0 even when the daemon is down; `version` does not.
                .args(["version", "--format", "{{.Server.Version}}"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status();
            matches!(
                tokio::time::timeout(Duration::from_secs(15), probe).await,
                Ok(Ok(s)) if s.success()
            )
        })
        .await
}

/// Picks how a tool will run, or explains why it cannot.
pub async fn resolve(tool: &Tool, mode: DockerMode) -> Result<Engine, String> {
    if mode != DockerMode::Always
        && let Some(p) = which(tool.binary)
    {
        return Ok(Engine::Native(p));
    }
    if mode == DockerMode::Never {
        return Err(format!(
            "`{}` not found on PATH (docker disabled)",
            tool.binary
        ));
    }
    if docker_available().await {
        return Ok(Engine::Docker {
            image: tool.image.clone(),
            entrypoint: tool.entrypoint,
        });
    }
    Err(format!(
        "`{}` not found on PATH and Docker engine is not reachable",
        tool.binary
    ))
}

pub fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| e.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &exts {
            let candidate = dir.join(format!("{binary}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[derive(Debug)]
pub struct Invocation {
    engine: Engine,
    args: Vec<String>,
    binds: Vec<(PathBuf, String)>,
    volumes: Vec<(String, String)>,
    envs: Vec<(String, String)>,
    stdin: Option<Vec<u8>>,
    /// Never let Docker pull an image (offline scans).
    offline: bool,
}

#[derive(Debug)]
pub struct ToolOutput {
    pub stdout: String,
    pub stderr: String,
}

impl Invocation {
    pub fn new(engine: Engine) -> Self {
        Invocation {
            engine,
            args: Vec::new(),
            binds: Vec::new(),
            volumes: Vec::new(),
            envs: Vec::new(),
            stdin: None,
            offline: false,
        }
    }

    /// Forbid Docker from pulling the image, so `--offline` makes no requests.
    pub fn offline(&mut self) -> &mut Self {
        self.offline = true;
        self
    }

    /// Environment variable for the tool process (or container).
    pub fn env(&mut self, key: &str, value: &str) -> &mut Self {
        self.envs.push((key.to_string(), value.to_string()));
        self
    }

    pub fn is_docker(&self) -> bool {
        matches!(self.engine, Engine::Docker { .. })
    }

    pub fn arg(&mut self, a: impl Into<String>) -> &mut Self {
        self.args.push(a.into());
        self
    }

    pub fn args<I, S>(&mut self, items: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(items.into_iter().map(Into::into));
        self
    }

    /// Returns the path the tool should see: the host path natively, or a
    /// read-only bind-mounted path inside the container.
    pub fn map_path(&mut self, host: &Path) -> Result<String> {
        let canonical = dunce_canonicalize(host)?;
        if !self.is_docker() {
            return Ok(canonical.display().to_string());
        }
        let (dir, file) = if canonical.is_dir() {
            (canonical.clone(), None)
        } else {
            let parent = canonical
                .parent()
                .ok_or_else(|| anyhow!("{} has no parent directory", canonical.display()))?
                .to_path_buf();
            (
                parent,
                canonical
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned()),
            )
        };
        let target = match self.binds.iter().find(|(h, _)| *h == dir) {
            Some((_, t)) => t.clone(),
            None => {
                let t = format!("/reddog/in{}", self.binds.len());
                self.binds.push((dir, t.clone()));
                t
            }
        };
        Ok(match file {
            Some(f) => format!("{target}/{f}"),
            None => target,
        })
    }

    /// Named Docker volume for scanner caches (vulnerability DBs, templates).
    pub fn cache_volume(&mut self, name: &str, container_path: &str) -> &mut Self {
        self.volumes
            .push((name.to_string(), container_path.to_string()));
        self
    }

    pub fn stdin(&mut self, data: impl Into<Vec<u8>>) -> &mut Self {
        self.stdin = Some(data.into());
        self
    }

    pub async fn run(mut self, timeout: Duration, ok_codes: &[i32]) -> Result<ToolOutput> {
        let stdin_data = self.stdin.take();
        let container_name = format!("reddog-{}", unique_suffix());
        let mut cmd = match &self.engine {
            Engine::Native(bin) => {
                let mut c = Command::new(bin);
                c.args(&self.args);
                c.envs(self.envs.iter().map(|(k, v)| (k, v)));
                c
            }
            Engine::Docker { image, entrypoint } => {
                let mut c = Command::new("docker");
                c.args(["run", "--rm", "--name", &container_name]);
                if self.offline {
                    c.arg("--pull=never");
                }
                c.args(["--security-opt", "no-new-privileges", "--cap-drop", "ALL"]);
                if stdin_data.is_some() {
                    c.arg("-i");
                }
                // Host networking only behaves as expected on a Linux engine.
                if cfg!(target_os = "linux") {
                    c.args(["--network", "host"]);
                }
                for (host, target) in &self.binds {
                    c.arg("--mount").arg(format!(
                        "type=bind,source={},target={target},readonly",
                        host.display()
                    ));
                }
                for (name, target) in &self.volumes {
                    c.arg("--mount")
                        .arg(format!("type=volume,source={name},target={target}"));
                }
                for (k, v) in &self.envs {
                    c.arg("-e").arg(format!("{k}={v}"));
                }
                if let Some(ep) = entrypoint {
                    c.args(["--entrypoint", ep]);
                }
                c.arg(image).args(&self.args);
                c
            }
        };
        cmd.stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to start {}", self.engine.label()))?;
        if let (Some(data), Some(mut pipe)) = (stdin_data, child.stdin.take()) {
            pipe.write_all(&data).await.context("writing tool stdin")?;
            drop(pipe);
        }

        let out = match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(r) => r.context("waiting for tool")?,
            Err(_) => {
                if self.is_docker() {
                    // Killing the docker client does not stop the container.
                    let _ = Command::new("docker")
                        .args(["rm", "-f", &container_name])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
                bail!(
                    "{} timed out after {}s",
                    self.engine.label(),
                    timeout.as_secs()
                );
            }
        };
        let code = out.status.code().unwrap_or(-1);
        let output = ToolOutput {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        if !ok_codes.contains(&code) {
            bail!(
                "{} exited with code {code}: {}",
                self.engine.label(),
                tail(&output.stderr, 600)
            );
        }
        Ok(output)
    }
}

/// `std::fs::canonicalize` on Windows yields `\\?\` paths that Docker rejects.
fn dunce_canonicalize(p: &Path) -> Result<PathBuf> {
    let c = std::fs::canonicalize(p).with_context(|| format!("path {} not found", p.display()))?;
    let s = c.display().to_string();
    Ok(match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => c,
    })
}

pub fn tail(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    crate::model::fingerprint(&[&nanos.to_string(), &std::process::id().to_string()])[..12]
        .to_string()
}
