//! Web service checks: security headers, cookie flags, CORS, HTTPS
//! enforcement and a short list of high-signal sensitive paths.

use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result};
use regex::Regex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::ports::OpenPort;
use super::targets::Target;
use super::tls;
use crate::model::{Category, Finding, Location, Severity};

const SCANNER: &str = "web";
const MAX_RESPONSE: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct WebService {
    pub target: Target,
    pub port: u16,
    pub tls: bool,
}

impl WebService {
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            format!("{scheme}://{}", self.target.url_host())
        } else {
            format!("{scheme}://{}:{}", self.target.url_host(), self.port)
        }
    }

    fn location(&self) -> Location {
        Location::Network {
            host: self.target.name.clone(),
            port: Some(self.port),
            service: Some(if self.tls { "https" } else { "http" }.into()),
        }
    }
}

#[derive(Debug, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse_response(raw: &[u8]) -> Option<HttpResponse> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(HttpResponse {
        status,
        headers,
        body: body.to_string(),
    })
}

async fn exchange<S>(
    mut stream: S,
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<HttpResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: reddog/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let read_all = async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() >= MAX_RESPONSE {
                        break;
                    }
                }
                // Servers often reset TLS without close_notify; keep what we have.
                Err(_) => break,
            }
        }
    };
    let _ = tokio::time::timeout(timeout * 4, read_all).await;
    parse_response(&buf).context("not an HTTP response")
}

pub async fn fetch(svc: &WebService, path: &str, timeout: Duration) -> Result<HttpResponse> {
    let host_header = if [80, 443].contains(&svc.port) {
        svc.target.url_host()
    } else {
        format!("{}:{}", svc.target.url_host(), svc.port)
    };
    if svc.tls {
        let (stream, _) = tls::connect(&svc.target, svc.port, timeout).await?;
        exchange(stream, &host_header, path, timeout).await
    } else {
        let addr = SocketAddr::new(svc.target.addr, svc.port);
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr)).await??;
        exchange(tcp, &host_header, path, timeout).await
    }
}

fn prefers_tls(port: u16) -> bool {
    tls::TLS_PORTS.contains(&port)
}

/// Determines which open ports speak HTTP(S).
pub async fn discover(open: &[OpenPort], timeout: Duration) -> Vec<(WebService, HttpResponse)> {
    let mut found = Vec::new();
    for op in open {
        let web_like = matches!(
            op.service,
            "http" | "https" | "unknown" | "kibana" | "elasticsearch"
        ) || prefers_tls(op.port);
        if !web_like || op.banner.is_some() {
            continue;
        }
        let order = if prefers_tls(op.port) {
            [true, false]
        } else {
            [false, true]
        };
        for tls in order {
            let svc = WebService {
                target: op.target.clone(),
                port: op.port,
                tls,
            };
            if let Ok(resp) = fetch(&svc, "/", timeout).await {
                found.push((svc, resp));
                break;
            }
        }
    }
    found
}

pub async fn scan(open: &[OpenPort], timeout: Duration) -> (Vec<WebService>, Vec<Finding>) {
    let discovered = discover(open, timeout).await;
    let mut findings = Vec::new();
    for (svc, resp) in &discovered {
        findings.extend(assess(svc, resp));
        for probe in SENSITIVE_PATHS.iter() {
            if let Ok(r) = fetch(svc, probe.path, timeout).await
                && r.status == 200
                && (probe.matches)(&r.body)
            {
                findings.push(
                    Finding::new(
                        SCANNER,
                        probe.rule,
                        Category::Misconfiguration,
                        probe.severity,
                        probe.title,
                        svc.location(),
                    )
                    .description(format!("{}{} is publicly readable.", svc.url(), probe.path))
                    .remediation(probe.fix),
                );
            }
        }
    }
    (discovered.into_iter().map(|(s, _)| s).collect(), findings)
}

struct PathProbe {
    path: &'static str,
    rule: &'static str,
    title: &'static str,
    severity: Severity,
    matches: fn(&str) -> bool,
    fix: &'static str,
}

static DOTENV_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[A-Z][A-Z0-9_]{2,}=\S").expect("valid regex"));

static SENSITIVE_PATHS: LazyLock<Vec<PathProbe>> = LazyLock::new(|| {
    vec![
        PathProbe {
            path: "/.git/HEAD",
            rule: "git-metadata-exposed",
            title: "Git repository metadata exposed",
            severity: Severity::High,
            matches: |b| b.trim_start().starts_with("ref: refs/"),
            fix: "Block access to /.git in the web server and remove it from the document root.",
        },
        PathProbe {
            path: "/.env",
            rule: "dotenv-exposed",
            title: "Environment file exposed",
            severity: Severity::Critical,
            matches: |b| !b.contains("<html") && DOTENV_LINE.is_match(b),
            fix: "Remove .env from the document root, deny dotfiles, and rotate every secret in it.",
        },
        PathProbe {
            path: "/actuator/env",
            rule: "spring-actuator-env-exposed",
            title: "Spring Boot actuator /env exposed",
            severity: Severity::High,
            matches: |b| b.contains("\"propertySources\""),
            fix: "Restrict actuator endpoints to an internal management port with authentication.",
        },
        PathProbe {
            path: "/server-status",
            rule: "apache-server-status-exposed",
            title: "Apache server-status exposed",
            severity: Severity::Medium,
            matches: |b| b.contains("Apache Server Status"),
            fix: "Limit mod_status to localhost or management networks.",
        },
        PathProbe {
            path: "/phpinfo.php",
            rule: "phpinfo-exposed",
            title: "phpinfo() page exposed",
            severity: Severity::Medium,
            matches: |b| b.contains("PHP Version") && b.contains("phpinfo"),
            fix: "Delete diagnostic scripts from production.",
        },
    ]
});

pub fn assess(svc: &WebService, r: &HttpResponse) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |rule: &str, sev: Severity, title: &str, desc: String, fix: &str| {
        out.push(
            Finding::new(
                SCANNER,
                rule,
                Category::Misconfiguration,
                sev,
                title,
                svc.location(),
            )
            .description(desc)
            .remediation(fix),
        );
    };
    let url = svc.url();

    if !svc.tls {
        let redirects_to_https = (300..400).contains(&r.status)
            && r.header("location")
                .is_some_and(|l| l.starts_with("https://"));
        if !redirects_to_https {
            add(
                "no-https-redirect",
                Severity::Medium,
                "HTTP served without redirect to HTTPS",
                format!("{url} answered {} over cleartext HTTP.", r.status),
                "Redirect all HTTP traffic to HTTPS (301) and enable HSTS.",
            );
        }
    } else {
        if (300..400).contains(&r.status)
            && r.header("location")
                .is_some_and(|l| l.to_ascii_lowercase().starts_with("http://"))
        {
            add(
                "https-downgrade-redirect",
                Severity::Medium,
                "HTTPS redirects to cleartext HTTP",
                format!(
                    "{url} redirects to {}.",
                    r.header("location").unwrap_or_default()
                ),
                "Keep redirects on https:// so sessions never cross cleartext.",
            );
        }
        match r.header("strict-transport-security") {
            None => add(
                "missing-hsts",
                Severity::Medium,
                "Missing Strict-Transport-Security header",
                format!("{url} does not send HSTS."),
                "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            ),
            Some(v) => {
                let max_age = v
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("max-age="))
                    .and_then(|n| n.trim_matches('"').parse::<u64>().ok())
                    .unwrap_or(0);
                if max_age < 15_552_000 {
                    add(
                        "weak-hsts",
                        Severity::Low,
                        "HSTS max-age below 180 days",
                        format!("{url} sends HSTS max-age={max_age}."),
                        "Use max-age of at least 31536000 seconds.",
                    );
                }
                let include_subdomains = v
                    .split(';')
                    .any(|p| p.trim().eq_ignore_ascii_case("includesubdomains"));
                if !include_subdomains {
                    add(
                        "hsts-no-includesubdomains",
                        Severity::Info,
                        "HSTS does not cover subdomains",
                        format!("{url} sends HSTS without includeSubDomains."),
                        "Add `includeSubDomains` once every subdomain serves HTTPS.",
                    );
                }
            }
        }
    }

    // Redirect responses rarely carry page-level headers; judge the final page only.
    let is_page = (200..300).contains(&r.status);
    let csp = r.header("content-security-policy");
    if is_page {
        match csp {
            None => {
                let report_only = r.header("content-security-policy-report-only").is_some();
                add(
                    "missing-csp",
                    Severity::Low,
                    "Missing Content-Security-Policy header",
                    if report_only {
                        format!("{url} sends only CSP-Report-Only, which blocks nothing.")
                    } else {
                        format!("{url} sends no CSP; XSS impact is not contained.")
                    },
                    "Define a restrictive Content-Security-Policy.",
                );
            }
            Some(policy) => {
                let weaknesses = csp_weaknesses(policy);
                if !weaknesses.is_empty() {
                    let script_exec = weaknesses.iter().any(|w| w.allows_script);
                    add(
                        "weak-csp",
                        if script_exec {
                            Severity::Medium
                        } else {
                            Severity::Low
                        },
                        "Content-Security-Policy is weak",
                        format!(
                            "{url} CSP: {}.",
                            weaknesses
                                .iter()
                                .map(|w| w.issue)
                                .collect::<Vec<_>>()
                                .join("; ")
                        ),
                        "Drop 'unsafe-inline'/'unsafe-eval' and wildcard sources from script-src \
                         (use nonces or hashes), and set object-src 'none' and base-uri 'self'.",
                    );
                }
            }
        }
        let frame_protected = r.header("x-frame-options").is_some()
            || csp.is_some_and(|c| c.contains("frame-ancestors"));
        if !frame_protected {
            add(
                "missing-clickjacking-protection",
                Severity::Low,
                "No clickjacking protection",
                format!("{url} sends neither X-Frame-Options nor CSP frame-ancestors."),
                "Send `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
            );
        }
        if !r
            .header("x-content-type-options")
            .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"))
        {
            add(
                "missing-nosniff",
                Severity::Low,
                "Missing X-Content-Type-Options: nosniff",
                format!("{url} allows MIME sniffing."),
                "Send `X-Content-Type-Options: nosniff`.",
            );
        }
        if r.body.contains("<title>Index of /") {
            add(
                "directory-listing",
                Severity::Medium,
                "Directory listing enabled",
                format!("{url} returns an auto-generated directory index."),
                "Disable autoindex/directory browsing.",
            );
        }
    }

    if let Some(server) = r.header("server")
        && server.chars().any(|c| c.is_ascii_digit())
    {
        add(
            "server-version-disclosure",
            Severity::Low,
            "Server header discloses version",
            format!("Server: {server}"),
            "Suppress version tokens (e.g. `server_tokens off;`, `ServerTokens Prod`).",
        );
    }
    if let Some(p) = r.header("x-powered-by") {
        add(
            "x-powered-by-disclosure",
            Severity::Low,
            "X-Powered-By header discloses technology",
            format!("X-Powered-By: {p}"),
            "Remove the X-Powered-By header.",
        );
    }
    if r.header("access-control-allow-origin") == Some("*")
        && r.header("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        add(
            "cors-wildcard-credentials",
            Severity::High,
            "CORS allows any origin with credentials",
            format!("{url} sends ACAO: * together with ACAC: true."),
            "Reflect only an allow-list of trusted origins.",
        );
    }

    for cookie in r.all("set-cookie") {
        let name = cookie.split('=').next().unwrap_or("").trim().to_string();
        // Attribute names only: a cookie *value* containing "secure" must not count.
        let attrs: Vec<String> = cookie
            .split(';')
            .skip(1)
            .map(|a| {
                a.split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .collect();
        let has = |a: &str| attrs.iter().any(|x| x == a);
        let mut missing = Vec::new();
        if svc.tls && !has("secure") {
            missing.push("Secure");
        }
        if !has("httponly") {
            missing.push("HttpOnly");
        }
        if !has("samesite") {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            let sev = if missing.contains(&"Secure") {
                Severity::Medium
            } else {
                Severity::Low
            };
            out.push(
                Finding::new(
                    SCANNER,
                    "insecure-cookie",
                    Category::Misconfiguration,
                    sev,
                    format!("Cookie `{name}` missing {}", missing.join(", ")),
                    svc.location(),
                )
                .description(format!(
                    "{url} sets cookie `{name}` without {}.",
                    missing.join(", ")
                ))
                .remediation("Set Secure, HttpOnly and SameSite on session cookies.")
                .fingerprint_with(&name),
            );
        }
    }
    out
}

pub struct CspWeakness {
    pub issue: &'static str,
    /// The weakness lets injected script run, i.e. CSP does not mitigate XSS.
    pub allows_script: bool,
}

/// Evaluates the enforced policy the way browsers resolve script execution:
/// `script-src` falls back to `default-src`; nonces/hashes neutralize
/// 'unsafe-inline' in CSP2+ browsers.
pub fn csp_weaknesses(policy: &str) -> Vec<CspWeakness> {
    let directives: Vec<(String, Vec<String>)> = policy
        .split(';')
        .filter_map(|d| {
            let mut parts = d.split_whitespace();
            let name = parts.next()?.to_ascii_lowercase();
            Some((name, parts.map(str::to_ascii_lowercase).collect()))
        })
        .collect();
    let get = |name: &str| {
        directives
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    };
    let mut out = Vec::new();
    let mut push = |issue, allows_script| {
        out.push(CspWeakness {
            issue,
            allows_script,
        })
    };

    match get("script-src").or_else(|| get("default-src")) {
        None => push("no script-src or default-src", true),
        Some(src) => {
            let has = |t: &str| src.iter().any(|s| s == t);
            let has_nonce_or_hash = src.iter().any(|s| {
                s.starts_with("'nonce-")
                    || s.starts_with("'sha256-")
                    || s.starts_with("'sha384-")
                    || s.starts_with("'sha512-")
            });
            if has("'unsafe-inline'") && !has_nonce_or_hash && !has("'strict-dynamic'") {
                push("script-src allows 'unsafe-inline'", true);
            }
            if has("'unsafe-eval'") {
                push("script-src allows 'unsafe-eval'", false);
            }
            if src
                .iter()
                .any(|s| s == "*" || s == "http:" || s == "https:" || s == "data:")
            {
                push(
                    "script-src allows wildcard, scheme-only or data: sources",
                    true,
                );
            }
        }
    }
    let object_locked = get("object-src")
        .or_else(|| get("default-src"))
        .is_some_and(|v| v == ["'none'"]);
    if !object_locked {
        push("object-src is not 'none'", false);
    }
    if get("base-uri").is_none() {
        push("base-uri is not restricted", false);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(tls: bool) -> WebService {
        WebService {
            target: Target {
                name: "app.corp".into(),
                addr: "10.0.0.1".parse().unwrap(),
            },
            port: if tls { 443 } else { 80 },
            tls,
        }
    }

    #[test]
    fn parses_and_assesses_insecure_https_page() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: Express\r\n\
Set-Cookie: sid=abc; Path=/\r\nAccess-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Credentials: true\r\n\r\n<title>Index of /</title>";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        let ids: Vec<String> = assess(&svc(true), &r)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        for expected in [
            "missing-hsts",
            "missing-csp",
            "missing-clickjacking-protection",
            "missing-nosniff",
            "directory-listing",
            "server-version-disclosure",
            "x-powered-by-disclosure",
            "cors-wildcard-credentials",
            "insecure-cookie",
        ] {
            assert!(
                ids.iter().any(|i| i == expected),
                "missing {expected}: {ids:?}"
            );
        }
    }

    #[test]
    fn hardened_responses_are_clean() {
        let redirect = parse_response(
            b"HTTP/1.1 301 Moved\r\nLocation: https://app.corp/\r\nServer: nginx\r\n\r\n",
        )
        .unwrap();
        assert!(assess(&svc(false), &redirect).is_empty());

        let page = parse_response(
            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\r\n\
X-Content-Type-Options: nosniff\r\nSet-Cookie: sid=1; Secure; HttpOnly; SameSite=Lax\r\n\r\nok",
        )
        .unwrap();
        assert!(assess(&svc(true), &page).is_empty());
    }

    #[test]
    fn csp_strength() {
        let issues = |p: &str| -> Vec<&str> { csp_weaknesses(p).iter().map(|w| w.issue).collect() };
        assert!(
            issues("default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'self'")
                .is_empty()
        );
        let weak = csp_weaknesses("default-src * 'unsafe-inline' 'unsafe-eval'");
        assert!(weak.iter().any(|w| w.allows_script));
        assert_eq!(
            weak.len(),
            5,
            "{:?}",
            issues("default-src * 'unsafe-inline' 'unsafe-eval'")
        );
        // A nonce neutralizes 'unsafe-inline' (CSP2 back-compat pattern).
        assert!(
            !csp_weaknesses(
                "script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'"
            )
            .iter()
            .any(|w| w.allows_script)
        );
        assert!(issues("frame-ancestors 'none'").contains(&"no script-src or default-src"));
    }

    #[test]
    fn redirects_hsts_and_cookie_attributes() {
        let downgrade = parse_response(
            b"HTTP/1.1 302 Found\r\nLocation: http://app.corp/login\r\n\
Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\r\n",
        )
        .unwrap();
        let ids: Vec<String> = assess(&svc(true), &downgrade)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ids, ["https-downgrade-redirect"]);

        let page = parse_response(
            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\r\n\
X-Content-Type-Options: nosniff\r\nSet-Cookie: token=secure-httponly; Path=/\r\n\r\nok",
        )
        .unwrap();
        let findings = assess(&svc(true), &page);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"hsts-no-includesubdomains"), "{ids:?}");
        // The value "secure-httponly" must not satisfy the attribute checks.
        let cookie = findings
            .iter()
            .find(|f| f.rule_id == "insecure-cookie")
            .expect("cookie finding");
        assert!(
            cookie.title.contains("Secure, HttpOnly, SameSite"),
            "{}",
            cookie.title
        );
    }

    #[test]
    fn url_formatting() {
        assert_eq!(svc(true).url(), "https://app.corp");
        let mut s = svc(false);
        s.port = 8080;
        assert_eq!(s.url(), "http://app.corp:8080");
        assert!(parse_response(b"SSH-2.0-OpenSSH").is_none());
        assert!(DOTENV_LINE.is_match("DB_PASSWORD=x\n"));
    }
}
