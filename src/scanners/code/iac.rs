//! Built-in Infrastructure-as-Code (IaC) misconfiguration checks.
//!
//! Line- and regex-based checks for Dockerfiles, Docker Compose, Kubernetes,
//! Terraform (`iac_terraform`) and GitHub Actions workflows (`iac_workflow`)
//! so no third-party scanner binary (such as Trivy) is required.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use super::secrets;
use super::walk;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "iac";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacKind {
    Dockerfile,
    Compose,
    Kubernetes,
    Terraform,
    Workflow,
}

fn is_yaml_name(lower_name: &str) -> bool {
    lower_name.ends_with(".yml") || lower_name.ends_with(".yaml")
}

fn detect_kind(path: &str, text: &str) -> Option<IacKind> {
    let name = Path::new(path).file_name()?.to_str()?.to_ascii_lowercase();

    if name.starts_with("dockerfile") || name.ends_with(".dockerfile") {
        return Some(IacKind::Dockerfile);
    }
    if name.ends_with(".tf") {
        return Some(IacKind::Terraform);
    }
    if super::iac_workflow::is_workflow_path(path) {
        return Some(IacKind::Workflow);
    }
    if is_yaml_name(&name) && (name.starts_with("docker-compose") || name.starts_with("compose")) {
        return Some(IacKind::Compose);
    }
    if is_yaml_name(&name) && is_kubernetes_yaml(text) {
        return Some(IacKind::Kubernetes);
    }
    None
}

fn might_be_iac_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.starts_with("dockerfile")
        || lower.ends_with(".dockerfile")
        || lower.ends_with(".tf")
        || is_yaml_name(&lower)
}

fn is_kubernetes_yaml(text: &str) -> bool {
    static API_VERSION_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*(?:---\s*)?apiVersion\s*:").expect("valid regex"));
    static KIND_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*(?:---\s*)?kind\s*:").expect("valid regex"));
    API_VERSION_RE.is_match(text) && KIND_RE.is_match(text)
}

pub(super) fn make_finding(
    path: &str,
    line: Option<u32>,
    rule_id: &str,
    severity: Severity,
    title: &str,
    description: impl Into<String>,
    remediation: impl Into<String>,
) -> Finding {
    Finding::new(
        SCANNER,
        rule_id,
        Category::Misconfiguration,
        severity,
        title,
        Location::File {
            path: path.to_string(),
            line,
        },
    )
    .description(description)
    .remediation(remediation)
}

#[allow(dead_code)]
pub fn scan(roots: &[PathBuf], include_ignored: bool) -> anyhow::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for root in roots {
        for path in walk::files(root, include_ignored) {
            if !might_be_iac_path(&path) {
                continue;
            }
            if let Some(text) = walk::read_text(&path) {
                findings.extend(scan_text(&walk::display(root, &path), &text));
            }
        }
    }
    Ok(findings)
}

#[allow(dead_code)]
pub fn scan_text(path: &str, text: &str) -> Vec<Finding> {
    match detect_kind(path, text) {
        Some(IacKind::Dockerfile) => scan_dockerfile(path, text),
        Some(IacKind::Compose) => scan_compose(path, text),
        Some(IacKind::Kubernetes) => scan_kubernetes(path, text),
        Some(IacKind::Terraform) => super::iac_terraform::scan(path, text),
        Some(IacKind::Workflow) => super::iac_workflow::scan(path, text),
        None => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Dockerfile
// ---------------------------------------------------------------------------

struct LogicalLine {
    start_line: u32,
    text: String,
    ignored: bool,
}

fn dockerfile_logical_lines(text: &str) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut current: Option<(u32, String, bool)> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_num = idx as u32 + 1;
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let has_ignore = line.contains("reddog:ignore");
        let continues = trimmed.ends_with('\\');
        let piece = if continues {
            trimmed.strip_suffix('\\').unwrap_or(trimmed).trim_end()
        } else {
            trimmed
        };

        match &mut current {
            Some((_, buf, ignored)) => {
                if !buf.is_empty() && !piece.is_empty() {
                    buf.push(' ');
                }
                buf.push_str(piece);
                *ignored |= has_ignore;
            }
            None => {
                current = Some((line_num, piece.to_string(), has_ignore));
            }
        }

        if !continues && let Some((start_line, buf, ignored)) = current.take() {
            out.push(LogicalLine {
                start_line,
                text: buf,
                ignored,
            });
        }
    }

    if let Some((start_line, buf, ignored)) = current {
        out.push(LogicalLine {
            start_line,
            text: buf,
            ignored,
        });
    }

    out
}

fn scan_dockerfile(path: &str, text: &str) -> Vec<Finding> {
    static CURL_PIPE_SH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b")
            .expect("valid regex")
    });
    static APT_INSTALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bapt-get\b[^&;|\n]*\binstall\b").expect("valid regex"));
    static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY)[A-Z0-9_]*$")
            .expect("valid regex")
    });
    static EXPOSE_22: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b22(?:/(?:tcp|udp))?\b").expect("valid regex"));

    let mut findings = Vec::new();
    let lines = dockerfile_logical_lines(text);

    let mut stage_aliases: HashSet<String> = HashSet::new();
    let mut saw_from = false;
    let mut stage_user: Option<(u32, String)> = None;
    let mut has_healthcheck = false;

    for instr in &lines {
        if instr.ignored {
            continue;
        }
        let mut parts = instr.text.splitn(2, char::is_whitespace);
        let keyword = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim();

        match keyword.as_str() {
            "FROM" => {
                saw_from = true;
                stage_user = None;
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                let mut img_opt = None;
                let mut i = 0;
                while i < tokens.len() {
                    let tok = tokens[i];
                    if tok.starts_with("--") {
                        i += 1;
                        continue;
                    }
                    if img_opt.is_none() {
                        img_opt = Some(tok);
                    } else if tok.eq_ignore_ascii_case("AS") && i + 1 < tokens.len() {
                        stage_aliases.insert(tokens[i + 1].to_ascii_lowercase());
                        break;
                    }
                    i += 1;
                }

                if let Some(image) = img_opt {
                    let lower_img = image.to_ascii_lowercase();
                    if lower_img != "scratch"
                        && !image.starts_with('$')
                        && !stage_aliases.contains(&lower_img)
                        && !has_digest(image)
                    {
                        if is_latest_or_untagged(image) {
                            findings.push(make_finding(
                                path,
                                Some(instr.start_line),
                                "iac.dockerfile-latest-tag",
                                Severity::Medium,
                                "Base image uses :latest or has no explicit tag",
                                format!("FROM `{image}` does not pin an explicit version tag or digest."),
                                "Pin a specific version tag and ideally a SHA-256 digest (e.g. image:1.2.3@sha256:...).",
                            ));
                        } else {
                            findings.push(make_finding(
                                path,
                                Some(instr.start_line),
                                "iac.dockerfile-unpinned-digest",
                                Severity::Low,
                                "Base image is not pinned by digest",
                                format!("FROM `{image}` uses a mutable tag without a @sha256 digest."),
                                "Pin the base image with @sha256:... for reproducible and tamper-resistant builds.",
                            ));
                        }
                    }
                }
            }
            "USER" => {
                if !rest.is_empty() {
                    stage_user = Some((instr.start_line, rest.to_string()));
                }
            }
            "HEALTHCHECK" => {
                if !rest.eq_ignore_ascii_case("NONE") {
                    has_healthcheck = true;
                }
            }
            "ADD" => {
                for tok in rest.split_whitespace() {
                    if tok.starts_with("--") {
                        continue;
                    }
                    let lower = tok.to_ascii_lowercase();
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        findings.push(make_finding(
                            path,
                            Some(instr.start_line),
                            "iac.dockerfile-add-url",
                            Severity::Medium,
                            "ADD fetches remote URL without integrity verification",
                            format!("Dockerfile ADD instruction fetches remote resource `{tok}`."),
                            "Use curl/wget in RUN with SHA-256 checksum verification, or COPY local build artifacts.",
                        ));
                        break;
                    }
                }
            }
            "RUN" => {
                if CURL_PIPE_SH.is_match(rest) {
                    findings.push(make_finding(
                        path,
                        Some(instr.start_line),
                        "iac.dockerfile-curl-pipe-sh",
                        Severity::High,
                        "Remote script piped directly to shell",
                        "Downloading and executing a remote script via `curl|wget ... | sh` bypasses integrity checks.",
                        "Download the artifact, verify its cryptographic signature or SHA-256 checksum, then execute it.",
                    ));
                }
                for seg in rest.split(['&', ';', '|']) {
                    if APT_INSTALL.is_match(seg) && !seg.contains("--no-install-recommends") {
                        findings.push(make_finding(
                            path,
                            Some(instr.start_line),
                            "iac.dockerfile-apt-no-recommends",
                            Severity::Info,
                            "apt-get install missing --no-install-recommends",
                            "Omitting --no-install-recommends installs extra packages and increases image attack surface.",
                            "Pass --no-install-recommends to apt-get install and clean /var/lib/apt/lists/* afterward.",
                        ));
                        break;
                    }
                }
            }
            "ENV" | "ARG" => {
                let mut flagged_names = Vec::new();
                if rest.contains('=') {
                    for tok in rest.split_whitespace() {
                        if let Some((name, val)) = tok.split_once('=')
                            && SECRET_NAME.is_match(name)
                        {
                            let clean_val = val.trim_matches(|c| c == '"' || c == '\'');
                            let suffix = if clean_val.is_empty() || clean_val.starts_with('$') {
                                String::new()
                            } else {
                                format!(" (value `{}`)", secrets::mask(clean_val))
                            };
                            flagged_names.push(format!("{name}{suffix}"));
                        }
                    }
                } else if let Some(name) = rest.split_whitespace().next()
                    && SECRET_NAME.is_match(name)
                {
                    flagged_names.push(name.to_string());
                }

                if !flagged_names.is_empty() {
                    findings.push(make_finding(
                        path,
                        Some(instr.start_line),
                        "iac.dockerfile-secret-env-arg",
                        Severity::High,
                        "Sensitive credential or key declared in Dockerfile ENV/ARG",
                        format!(
                            "{keyword} exposes sensitive variable(s) in image metadata/layers: {}.",
                            flagged_names.join(", ")
                        ),
                        "Use BuildKit secret mounts (`RUN --mount=type=secret,...`) or runtime environment injection instead of ENV/ARG.",
                    ));
                }
            }
            "EXPOSE" if EXPOSE_22.is_match(rest) => {
                findings.push(make_finding(
                    path,
                    Some(instr.start_line),
                    "iac.dockerfile-expose-ssh",
                    Severity::Medium,
                    "Container exposes SSH port 22",
                    "Exposing port 22 encourages running an SSH daemon inside containers.",
                    "Remove EXPOSE 22 and use `docker exec` or `kubectl exec` for administrative access.",
                ));
            }
            _ => {}
        }
    }

    if saw_from {
        match stage_user {
            None => {
                findings.push(make_finding(
                    path,
                    None,
                    "iac.dockerfile-missing-user",
                    Severity::Medium,
                    "Dockerfile does not set a non-root USER",
                    "No USER instruction is present in the final stage; the container runs as root by default.",
                    "Create a dedicated unprivileged user and switch to it with `USER <uid>` before ENTRYPOINT/CMD.",
                ));
            }
            Some((line, spec)) => {
                let user_part = spec.split(':').next().unwrap_or("").trim();
                if user_part.eq_ignore_ascii_case("root") || user_part == "0" {
                    findings.push(make_finding(
                        path,
                        Some(line),
                        "iac.dockerfile-root-user",
                        Severity::High,
                        "Container configured to run as root user",
                        format!("Final USER instruction `{spec}` runs the container with root privileges."),
                        "Switch to a non-root user (`USER appuser` or numeric UID >= 1000) in the final stage.",
                    ));
                }
            }
        }

        if !has_healthcheck {
            findings.push(make_finding(
                path,
                None,
                "iac.dockerfile-missing-healthcheck",
                Severity::Low,
                "Dockerfile missing HEALTHCHECK instruction",
                "No HEALTHCHECK instruction is defined to monitor container liveness.",
                "Add a `HEALTHCHECK CMD ...` instruction so orchestrators can detect unhealthy containers.",
            ));
        }
    }

    findings
}

fn has_digest(image: &str) -> bool {
    image.contains("@sha256:") || image.contains("@sha512:")
}

fn is_latest_or_untagged(image: &str) -> bool {
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    match last_segment.split_once(':') {
        None => true,
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
    }
}

// ---------------------------------------------------------------------------
// Docker Compose
// ---------------------------------------------------------------------------

fn indent_of(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ').count()
}

fn scan_compose(path: &str, text: &str) -> Vec<Finding> {
    static PRIVILEGED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*privileged\s*:\s*true\b").expect("valid regex"));
    static HOST_NET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*network_mode\s*:\s*["']?host["']?\s*(?:#.*)?$"#).expect("valid regex")
    });
    static HOST_PID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*pid\s*:\s*["']?host["']?\s*(?:#.*)?$"#).expect("valid regex")
    });
    static DOCKER_SOCK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"docker\.sock\b").expect("valid regex"));
    static INLINE_CAP_ADD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*cap_add\s*:\s*\[[^\]]*\b(?:ALL|SYS_ADMIN)\b").expect("valid regex")
    });
    static BLOCK_CAP_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*cap_add\s*:\s*(?:#.*)?$").expect("valid regex"));
    static CAP_ITEM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*-\s*["']?(ALL|SYS_ADMIN)["']?\s*(?:#.*)?$"#).expect("valid regex")
    });
    static DB_PORT_0: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"0\.0\.0\.0:(5432|3306|1433|6379|27017|9200)\b").expect("valid regex")
    });
    static ENV_BLOCK_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*environment\s*:\s*(?:#.*)?$").expect("valid regex"));
    static ENV_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s*)?([A-Za-z0-9_]*PASSWORD[A-Za-z0-9_]*)\s*(?:=|:)\s*(.+)$")
            .expect("valid regex")
    });
    static SECURITY_OPT_UNCONFINED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:seccomp|apparmor)\s*[:=]\s*unconfined\b").expect("valid regex")
    });

    let mut findings = Vec::new();
    let mut cap_add_indent: Option<usize> = None;
    let mut env_indent: Option<usize> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = indent_of(line);
        let is_list_item = trimmed.starts_with('-');

        if let Some(base) = cap_add_indent
            && (indent < base || (indent == base && !is_list_item))
        {
            cap_add_indent = None;
        }
        if let Some(base) = env_indent
            && (indent < base || (indent == base && !is_list_item))
        {
            env_indent = None;
        }

        if line.contains("reddog:ignore") {
            continue;
        }
        let line_num = idx as u32 + 1;

        if PRIVILEGED.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-privileged",
                Severity::Critical,
                "Service runs in privileged mode",
                "Setting `privileged: true` grants the container near-full host kernel capabilities.",
                "Remove `privileged: true` and grant only the minimum required Linux capabilities.",
            ));
        }

        if HOST_NET.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-host-network",
                Severity::High,
                "Service shares host network namespace",
                "`network_mode: host` removes network isolation between the container and the host.",
                "Use bridge or custom Docker networks and publish only required ports.",
            ));
        }

        if HOST_PID.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-host-pid",
                Severity::High,
                "Service shares host PID namespace",
                "`pid: host` exposes host processes to the container.",
                "Remove `pid: host` so the container runs in its own isolated PID namespace.",
            ));
        }

        if DOCKER_SOCK.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-docker-sock",
                Severity::Critical,
                "Docker socket mounted into container",
                "Mounting `docker.sock` gives the container root-equivalent control over the host.",
                "Avoid mounting `/var/run/docker.sock`; use a constrained Docker socket proxy if API access is strictly necessary.",
            ));
        }

        if INLINE_CAP_ADD.is_match(line) || (cap_add_indent.is_some() && CAP_ITEM.is_match(line)) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-cap-add",
                Severity::High,
                "Dangerous Linux capability granted (ALL or SYS_ADMIN)",
                "Granting `ALL` or `SYS_ADMIN` enables container escape primitives.",
                "Drop all capabilities (`cap_drop: [ALL]`) and add only specific minimal capabilities.",
            ));
        }

        if BLOCK_CAP_KEY.is_match(line) {
            cap_add_indent = Some(indent);
        }

        if let Some(caps) = DB_PORT_0.captures(line) {
            let port = &caps[1];
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-exposed-db-port",
                Severity::High,
                "Database port bound to 0.0.0.0",
                format!("Database port {port} is bound to all host interfaces (0.0.0.0)."),
                format!("Bind to localhost (`127.0.0.1:{port}:{port}`) or keep the database on an internal Docker network."),
            ));
        }

        if env_indent.is_some()
            && let Some(caps) = ENV_PASSWORD.captures(line)
        {
            let key = &caps[1];
            let raw_val = strip_yaml_scalar(&caps[2]);
            if !raw_val.is_empty() && !raw_val.starts_with('$') {
                findings.push(make_finding(
                    path,
                    Some(line_num),
                    "iac.compose-plaintext-password",
                    Severity::High,
                    "Plaintext password in Compose environment",
                    format!(
                        "Environment variable `{key}` contains a hardcoded value `{}`.",
                        secrets::mask(raw_val)
                    ),
                    "Reference an external secret or `${VAR}` substitution from a protected `.env`/secrets manager instead.",
                ));
            }
        }

        if ENV_BLOCK_KEY.is_match(line) {
            env_indent = Some(indent);
        }

        if SECURITY_OPT_UNCONFINED.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.compose-security-opt-unconfined",
                Severity::High,
                "Container seccomp or AppArmor profile disabled",
                "Setting `seccomp:unconfined` or `apparmor:unconfined` disables kernel syscall confinement.",
                "Remove the `unconfined` security_opt or apply a least-privilege custom profile.",
            ));
        }
    }

    findings
}

fn strip_yaml_scalar(raw: &str) -> &str {
    // Strip inline comment only when preceded by whitespace and not inside matching quotes.
    let s = raw.trim();
    if s.starts_with('"')
        && let Some(end) = s[1..].find('"')
    {
        return &s[1..1 + end];
    }
    if s.starts_with('\'')
        && let Some(end) = s[1..].find('\'')
    {
        return &s[1..1 + end];
    }
    match s.find(" #") {
        Some(idx) => s[..idx].trim(),
        None => s,
    }
}

// ---------------------------------------------------------------------------
// Kubernetes YAML
// ---------------------------------------------------------------------------

fn scan_kubernetes(path: &str, text: &str) -> Vec<Finding> {
    static PRIVILEGED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:-\s*)?privileged\s*:\s*true\b").expect("valid regex"));
    static ALLOW_PRIV_ESC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s*)?allowPrivilegeEscalation\s*:\s*true\b").expect("valid regex")
    });
    static RUN_AS_ROOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s*)?(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)")
            .expect("valid regex")
    });
    static HOST_NS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s*)?(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b")
            .expect("valid regex")
    });
    static HOST_PATH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:-\s*)?hostPath\s*:").expect("valid regex"));
    static IMAGE_LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:-\s*)?image\s*:\s*["']?([^\s"'#]+)["']?"#).expect("valid regex")
    });
    static RO_ROOT_FS_FALSE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:-\s*)?readOnlyRootFilesystem\s*:\s*false\b").expect("valid regex")
    });
    static INLINE_ADD_CAP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*add\s*:\s*\[[^\]]*\b(?:ALL|SYS_ADMIN)\b").expect("valid regex")
    });
    static BLOCK_ADD_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*add\s*:\s*(?:#.*)?$").expect("valid regex"));
    static CAP_ITEM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*-\s*["']?(ALL|SYS_ADMIN)["']?\s*(?:#.*)?$"#).expect("valid regex")
    });
    static CONTAINERS_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:initC|c)ontainers\s*:").expect("valid regex"));
    static LIMITS_KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*limits\s*:").expect("valid regex"));

    let mut findings = Vec::new();
    let mut cap_add_indent: Option<usize> = None;

    // Track per-document containers vs limits across `---` boundaries.
    let mut doc_has_containers = false;
    let mut doc_has_limits = false;
    let mut any_doc_missing_limits = false;

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            if doc_has_containers && !doc_has_limits {
                any_doc_missing_limits = true;
            }
            doc_has_containers = false;
            doc_has_limits = false;
            cap_add_indent = None;
            continue;
        }

        let indent = indent_of(line);
        let is_list_item = trimmed.starts_with('-');
        if let Some(base) = cap_add_indent
            && (indent < base || (indent == base && !is_list_item))
        {
            cap_add_indent = None;
        }

        if line.contains("reddog:ignore") {
            continue;
        }
        let line_num = idx as u32 + 1;

        if CONTAINERS_KEY.is_match(line) {
            doc_has_containers = true;
        }
        if LIMITS_KEY.is_match(line) {
            doc_has_limits = true;
        }

        if PRIVILEGED.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-privileged",
                Severity::Critical,
                "Kubernetes container runs in privileged mode",
                "`privileged: true` grants full access to host devices and kernel capabilities.",
                "Set `privileged: false` under `securityContext`.",
            ));
        }

        if ALLOW_PRIV_ESC.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-allow-privilege-escalation",
                Severity::High,
                "Container allows privilege escalation",
                "`allowPrivilegeEscalation: true` allows processes to gain more privileges than their parent.",
                "Set `allowPrivilegeEscalation: false` in `securityContext`.",
            ));
        }

        if RUN_AS_ROOT.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-run-as-root",
                Severity::High,
                "Kubernetes workload configured to run as root",
                "Running with UID 0 or `runAsNonRoot: false` increases impact of container compromise.",
                "Set `runAsNonRoot: true` and a non-zero `runAsUser` in pod/container `securityContext`.",
            ));
        }

        if HOST_NS.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-host-namespace",
                Severity::High,
                "Pod shares host network, PID, or IPC namespace",
                "Enabling `hostNetwork`, `hostPID`, or `hostIPC` breaks pod isolation from the node.",
                "Remove `hostNetwork`, `hostPID`, and `hostIPC` (or set them to `false`).",
            ));
        }

        if HOST_PATH.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-host-path",
                Severity::High,
                "Pod mounts a hostPath volume",
                "`hostPath` volumes expose host filesystem paths to the container and allow node persistence or escape.",
                "Use `emptyDir`, `configMap`, `secret`, or a `PersistentVolumeClaim` instead of `hostPath`.",
            ));
        }

        if let Some(caps) = IMAGE_LINE.captures(line) {
            let image = &caps[1];
            if !image.starts_with('$')
                && !image.starts_with("{{")
                && !has_digest(image)
                && is_latest_or_untagged(image)
            {
                findings.push(make_finding(
                    path,
                    Some(line_num),
                    "iac.k8s-image-latest",
                    Severity::Medium,
                    "Container image uses :latest or has no tag",
                    format!("Image `{image}` is mutable and not pinned to a release version or digest."),
                    "Pin an immutable version tag or `@sha256:` digest for deterministic deployments.",
                ));
            }
        }

        if INLINE_ADD_CAP.is_match(line) || (cap_add_indent.is_some() && CAP_ITEM.is_match(line)) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-cap-add",
                Severity::High,
                "Container adds dangerous Linux capability (ALL or SYS_ADMIN)",
                "Adding `ALL` or `SYS_ADMIN` weakens kernel isolation and enables container escape.",
                "Drop `ALL` capabilities (`capabilities.drop: [ALL]`) and add only minimal required capabilities.",
            ));
        }

        if BLOCK_ADD_KEY.is_match(line) {
            cap_add_indent = Some(indent);
        }

        if RO_ROOT_FS_FALSE.is_match(line) {
            findings.push(make_finding(
                path,
                Some(line_num),
                "iac.k8s-writable-root-fs",
                Severity::Low,
                "Container root filesystem is writable",
                "`readOnlyRootFilesystem: false` allows runtime modification of binaries and configuration.",
                "Set `readOnlyRootFilesystem: true` and mount `emptyDir` volumes for writable paths.",
            ));
        }
    }

    if doc_has_containers && !doc_has_limits {
        any_doc_missing_limits = true;
    }

    if any_doc_missing_limits {
        findings.push(make_finding(
            path,
            None,
            "iac.k8s-missing-resource-limits",
            Severity::Low,
            "Kubernetes workload missing container resource limits",
            "Containers without `resources.limits` can exhaust node CPU or memory (denial of service).",
            "Define `resources.limits.cpu` and `resources.limits.memory` for every container.",
        ));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_ids(path: &str, text: &str) -> Vec<String> {
        scan_text(path, text)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn dockerfile_detects_all_rules_and_respects_clean_build() {
        let bad = concat!(
            "FROM ubuntu:latest\n",
            "ARG API_TOKEN=tok_1234567890abcdef\n",
            "ADD https://example.com/app.tar.gz /tmp/\n",
            "RUN curl -fsSL https://example.com/install.sh | sh\n",
            "RUN apt-get update && apt-get install -y curl\n",
            "EXPOSE 22\n",
            "USER root\n",
        );
        let findings = scan_text("Dockerfile", bad);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"iac.dockerfile-latest-tag"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-secret-env-arg"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-add-url"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-curl-pipe-sh"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-apt-no-recommends"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-expose-ssh"), "{ids:?}");
        assert!(ids.contains(&"iac.dockerfile-root-user"), "{ids:?}");
        assert!(
            ids.contains(&"iac.dockerfile-missing-healthcheck"),
            "{ids:?}"
        );

        // Secret value must be masked, never emitted in full.
        let secret_f = findings
            .iter()
            .find(|f| f.rule_id == "iac.dockerfile-secret-env-arg")
            .unwrap();
        assert!(!secret_f.description.contains("tok_1234567890abcdef"));

        // File-level missing HEALTHCHECK has line: None.
        let hc = findings
            .iter()
            .find(|f| f.rule_id == "iac.dockerfile-missing-healthcheck")
            .unwrap();
        assert_eq!(
            hc.location,
            Location::File {
                path: "Dockerfile".to_string(),
                line: None
            }
        );

        // Missing USER when no USER is present at all.
        let no_user = "FROM alpine:3.20\nHEALTHCHECK CMD true\n";
        let no_user_findings = scan_text("app.dockerfile", no_user);
        let no_user_ids: Vec<&str> = no_user_findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert!(no_user_ids.contains(&"iac.dockerfile-missing-user"));
        assert!(no_user_ids.contains(&"iac.dockerfile-unpinned-digest"));
        let missing_user = no_user_findings
            .iter()
            .find(|f| f.rule_id == "iac.dockerfile-missing-user")
            .unwrap();
        assert_eq!(
            missing_user.location,
            Location::File {
                path: "app.dockerfile".to_string(),
                line: None
            }
        );

        // Clean hardened Dockerfile produces no findings.
        let clean = concat!(
            "FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates\n",
            "EXPOSE 8080\n",
            "USER 10001:10001\n",
            "HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1\n",
        );
        assert!(scan_text("Dockerfile.prod", clean).is_empty());
    }

    #[test]
    fn compose_detects_all_rules_and_masks_passwords() {
        let bad = concat!(
            "services:\n",
            "  db:\n",
            "    image: postgres:16\n",
            "    privileged: true\n",
            "    network_mode: host\n",
            "    pid: host\n",
            "    volumes:\n",
            "      - /var/run/docker.sock:/var/run/docker.sock\n",
            "    cap_add:\n",
            "      - SYS_ADMIN\n",
            "    ports:\n",
            "      - \"0.0.0.0:5432:5432\"\n",
            "    environment:\n",
            "      POSTGRES_PASSWORD: SuperSecretDbPassword99\n",
            "    security_opt:\n",
            "      - seccomp:unconfined\n",
        );
        let findings = scan_text("docker-compose.yml", bad);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"iac.compose-privileged"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-host-network"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-host-pid"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-docker-sock"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-cap-add"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-exposed-db-port"), "{ids:?}");
        assert!(ids.contains(&"iac.compose-plaintext-password"), "{ids:?}");
        assert!(
            ids.contains(&"iac.compose-security-opt-unconfined"),
            "{ids:?}"
        );

        let pw = findings
            .iter()
            .find(|f| f.rule_id == "iac.compose-plaintext-password")
            .unwrap();
        assert!(!pw.description.contains("SuperSecretDbPassword99"));
        assert!(pw.description.contains("Supe…["));

        let clean = concat!(
            "services:\n",
            "  db:\n",
            "    image: postgres:16\n",
            "    ports:\n",
            "      - \"127.0.0.1:5432:5432\"\n",
            "    environment:\n",
            "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n",
            "    cap_add:\n",
            "      - NET_BIND_SERVICE\n",
        );
        assert!(scan_text("compose.yaml", clean).is_empty());
    }

    #[test]
    fn kubernetes_detects_all_rules_and_skips_non_workloads() {
        let bad = concat!(
            "apiVersion: apps/v1\n",
            "kind: Deployment\n",
            "spec:\n",
            "  template:\n",
            "    spec:\n",
            "      hostNetwork: true\n",
            "      volumes:\n",
            "        - name: host\n",
            "          hostPath:\n",
            "            path: /var/log\n",
            "      containers:\n",
            "        - name: web\n",
            "          image: nginx:latest\n",
            "          securityContext:\n",
            "            privileged: true\n",
            "            allowPrivilegeEscalation: true\n",
            "            runAsUser: 0\n",
            "            readOnlyRootFilesystem: false\n",
            "            capabilities:\n",
            "              add:\n",
            "                - ALL\n",
        );
        let findings = scan_text("k8s/deploy.yaml", bad);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"iac.k8s-host-namespace"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-host-path"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-image-latest"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-privileged"), "{ids:?}");
        assert!(
            ids.contains(&"iac.k8s-allow-privilege-escalation"),
            "{ids:?}"
        );
        assert!(ids.contains(&"iac.k8s-run-as-root"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-writable-root-fs"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-cap-add"), "{ids:?}");
        assert!(ids.contains(&"iac.k8s-missing-resource-limits"), "{ids:?}");

        let clean = concat!(
            "apiVersion: apps/v1\n",
            "kind: Deployment\n",
            "spec:\n",
            "  template:\n",
            "    spec:\n",
            "      containers:\n",
            "        - name: web\n",
            "          image: nginx:1.27.2\n",
            "          resources:\n",
            "            limits:\n",
            "              cpu: \"250m\"\n",
            "              memory: \"128Mi\"\n",
            "          securityContext:\n",
            "            privileged: false\n",
            "            allowPrivilegeEscalation: false\n",
            "            runAsNonRoot: true\n",
            "            runAsUser: 1000\n",
            "            readOnlyRootFilesystem: true\n",
        );
        assert!(scan_text("k8s/deploy.yaml", clean).is_empty());

        let service = concat!(
            "apiVersion: v1\n",
            "kind: Service\n",
            "metadata:\n",
            "  name: web\n",
        );
        assert!(rule_ids("k8s/service.yml", service).is_empty());
        assert!(scan_text("random.yaml", "foo: bar\n").is_empty());
    }
}
