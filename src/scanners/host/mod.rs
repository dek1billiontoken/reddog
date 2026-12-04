pub mod nmap;
pub mod nuclei;
pub mod ports;
pub mod ssh_audit;
pub mod targets;
pub mod tls;
pub mod tls_legacy;
pub mod udp;
pub mod web;

use crate::runner::{self, Engine, Invocation, Tool};

use super::{Outcome, ScanContext, ScanError, ScanResult};
use ports::OpenPort;
use web::WebService;

pub async fn run_ports(ctx: &ScanContext, open_out: &mut Vec<OpenPort>) -> ScanResult {
    if ctx.targets.is_empty() {
        return Err(ScanError::Skip(
            "no network targets given (--target)".into(),
        ));
    }
    let (open, findings) = ports::scan(
        &ctx.targets,
        &ctx.ports,
        ctx.concurrency,
        ctx.connect_timeout,
    )
    .await;
    *open_out = open;
    Ok(Outcome::new("builtin", findings))
}

pub async fn run_udp(ctx: &ScanContext) -> ScanResult {
    if ctx.targets.is_empty() {
        return Err(ScanError::Skip(
            "no network targets given (--target)".into(),
        ));
    }
    Ok(Outcome::new(
        "builtin",
        udp::scan(&ctx.targets, ctx.concurrency, ctx.connect_timeout).await,
    ))
}

pub async fn run_web(
    ctx: &ScanContext,
    open: &[OpenPort],
    web_out: &mut Vec<WebService>,
) -> ScanResult {
    if open.is_empty() {
        return Err(ScanError::Skip(
            "no open ports (requires the `ports` scanner)".into(),
        ));
    }
    let (services, findings) = web::scan(open, ctx.connect_timeout).await;
    *web_out = services;
    Ok(Outcome::new("builtin", findings))
}

pub async fn run_tls(ctx: &ScanContext, open: &[OpenPort]) -> ScanResult {
    if open.is_empty() {
        return Err(ScanError::Skip(
            "no open ports (requires the `ports` scanner)".into(),
        ));
    }
    Ok(Outcome::new(
        "builtin",
        tls::scan(open, ctx.connect_timeout).await,
    ))
}

fn nmap_port_arg(spec: &str) -> String {
    match spec.trim() {
        "" | "top" => ports::TOP_PORTS
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        "all" => "1-65535".into(),
        // Already validated by ports::parse_ports: digits, commas and dashes only.
        other => other.replace(' ', ""),
    }
}

pub fn filter_offline_nmap_scripts(spec: &str, offline: bool) -> String {
    if !offline {
        return spec.to_string();
    }
    spec.split(',')
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("vulners")
                && !s.to_ascii_lowercase().starts_with("vulners.")
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub async fn run_nmap(ctx: &ScanContext) -> ScanResult {
    if ctx.targets.is_empty() {
        return Err(ScanError::Skip(
            "no network targets given (--target)".into(),
        ));
    }
    let tool = Tool {
        binary: "nmap",
        image: ctx.images.nmap.clone(),
        entrypoint: None,
    };
    let engine = runner::resolve(&tool, ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut inv = Invocation::new(engine);
    if ctx.offline {
        inv.offline();
    }
    // -sT: connect scan works unprivileged and inside a capability-dropped container.
    inv.args(["-sT", "-sV", "-Pn", "-T4", "--open", "-oX", "-"]);
    inv.arg("-p").arg(nmap_port_arg(&ctx.port_spec));
    let scripts = filter_offline_nmap_scripts(&ctx.nmap_scripts, ctx.offline);
    if !scripts.is_empty() {
        inv.arg("--script").arg(scripts);
    }
    inv.args(ctx.targets.iter().map(|t| t.name.clone()));
    let out = inv.run(ctx.tool_timeout, &[0]).await?;
    Ok(Outcome::new(label, nmap::parse_xml(&out.stdout)?))
}

pub async fn run_nuclei(ctx: &ScanContext, web: &[WebService]) -> ScanResult {
    let inputs: Vec<String> = if web.is_empty() {
        ctx.targets.iter().map(|t| t.name.clone()).collect()
    } else {
        web.iter().map(WebService::url).collect()
    };
    if inputs.is_empty() {
        return Err(ScanError::Skip(
            "no network targets given (--target)".into(),
        ));
    }
    let tool = Tool {
        binary: "nuclei",
        image: ctx.images.nuclei.clone(),
        entrypoint: None,
    };
    let engine = runner::resolve(&tool, ctx.docker)
        .await
        .map_err(ScanError::Skip)?;
    let label = engine.label();
    let mut inv = Invocation::new(engine);
    if ctx.offline {
        inv.offline();
    }
    inv.cache_volume("reddog-nuclei-home", "/root");
    inv.args([
        "-jsonl",
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-severity",
        "low,medium,high,critical",
        "-rate-limit",
        "50",
        "-timeout",
        "10",
    ]);
    if ctx.offline {
        inv.arg("-no-interactsh");
    }
    if let Some(templates) = &ctx.nuclei_templates {
        let mapped = inv.map_path(templates)?;
        inv.arg("-t").arg(mapped);
    }
    inv.stdin(inputs.join("\n") + "\n");
    let out = inv.run(ctx.tool_timeout, &[0]).await?;
    Ok(Outcome::new(label, nuclei::parse_jsonl(&out.stdout)?))
}

pub async fn run_ssh_audit(ctx: &ScanContext) -> ScanResult {
    if ctx.ssh_targets.is_empty() {
        return Err(ScanError::Skip("no SSH targets given (--ssh)".into()));
    }
    let ssh =
        runner::which("ssh").ok_or_else(|| ScanError::Skip("`ssh` client not found".into()))?;
    let script = format!(
        "{}{}",
        if ctx.ssh_trivy {
            "REDDOG_TRIVY=1\n"
        } else {
            ""
        },
        ssh_audit::SCRIPT.replace('\r', "")
    );
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    for t in &ctx.ssh_targets {
        let mut inv = Invocation::new(Engine::Native(ssh.clone()));
        inv.args(ssh_audit::ssh_args(t));
        inv.stdin(script.clone());
        match inv.run(ctx.tool_timeout, &[0]).await {
            Ok(out) => {
                let host = t.display();
                let (mut f, trivy) = ssh_audit::parse_output(&host, &out.stdout);
                if f.is_empty() {
                    errors.push(format!("{host}: no audit output (non-POSIX shell?)"));
                }
                if let Some(json) = trivy {
                    match super::code::external::parse_trivy(
                        &json,
                        "ssh-audit",
                        &format!("{host}:"),
                        None,
                    ) {
                        Ok(v) => f.extend(v),
                        Err(e) => errors.push(format!("{host}: trivy output: {e:#}")),
                    }
                }
                findings.extend(f);
            }
            Err(e) => errors.push(format!("{}: {e:#}", t.display())),
        }
    }
    if findings.is_empty() && !errors.is_empty() {
        return Err(ScanError::Fail(anyhow::anyhow!(errors.join("; "))));
    }
    Ok(Outcome {
        engine: format!("native:{}", ssh.display()),
        findings,
        errors,
        artifacts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nmap_ports() {
        assert_eq!(nmap_port_arg("all"), "1-65535");
        assert_eq!(nmap_port_arg("22, 80-90"), "22,80-90");
        assert!(nmap_port_arg("top").starts_with("21,22,"));
    }

    #[test]
    fn offline_strips_vulners_nmap_script() {
        assert_eq!(
            filter_offline_nmap_scripts("vulners,ssl-enum-ciphers", false),
            "vulners,ssl-enum-ciphers"
        );
        assert_eq!(
            filter_offline_nmap_scripts("vulners,ssl-enum-ciphers", true),
            "ssl-enum-ciphers"
        );
        assert_eq!(filter_offline_nmap_scripts("vulners", true), "");
    }
}
