//! Minimal HTTPS client for vulnerability-intelligence feeds.
//!
//! Deliberately small and dependency-free (beyond rustls) to keep reddog's
//! own supply chain short. Unlike the inspection-only TLS used by host
//! scanners, this client performs full WebPKI certificate validation: feed
//! data drives security decisions and must not be spoofable.
//!
//! Supported: HTTPS only, GET/POST, Content-Length and chunked bodies, up to
//! three same-scheme redirects, `HTTPS_PROXY` (CONNECT) with `NO_PROXY`, and
//! an extra CA bundle via `REDDOG_CA_BUNDLE` for TLS-inspecting proxies.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

const MAX_REDIRECTS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Plain HTTP, allowed only to a loopback host (a model server on this
    /// machine); everything else must be HTTPS.
    pub plain: bool,
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl Url {
    pub fn parse(raw: &str) -> Result<Url> {
        let (rest, plain) = match raw.strip_prefix("https://") {
            Some(r) => (r, false),
            None => (
                raw.strip_prefix("http://")
                    .ok_or_else(|| anyhow!("only https:// URLs are allowed for feeds: {raw}"))?,
                true,
            ),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            bail!("invalid URL authority in {raw}");
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(']') || h.ends_with(']') => {
                (h.to_string(), p.parse().context("invalid port")?)
            }
            _ => (authority.to_string(), 443),
        };
        let host = host.trim_matches(['[', ']']).to_string();
        if plain && !is_loopback(&host) {
            bail!("plain http:// is only allowed to a loopback host: {raw}");
        }
        let port = if plain && !authority.contains(':') {
            80
        } else {
            port
        };
        Ok(Url {
            host,
            port,
            path: path.to_string(),
            plain,
        })
    }

    fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn ok(self) -> Result<Response> {
        if (200..300).contains(&self.status) {
            Ok(self)
        } else {
            bail!(
                "HTTP {}: {}",
                self.status,
                String::from_utf8_lossy(&self.body[..self.body.len().min(300)])
            )
        }
    }
}

#[derive(Clone)]
pub struct HttpClient {
    tls: Arc<ClientConfig>,
    timeout: Duration,
    max_body: usize,
    proxy: Option<(String, u16)>,
    no_proxy: Vec<String>,
}

fn load_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(path) = std::env::var("REDDOG_CA_BUNDLE") {
        let mut added = 0;
        for cert in CertificateDer::pem_file_iter(&path)
            .with_context(|| format!("reading REDDOG_CA_BUNDLE {path}"))?
        {
            roots
                .add(cert.context("parsing certificate in REDDOG_CA_BUNDLE")?)
                .context("adding CA from REDDOG_CA_BUNDLE")?;
            added += 1;
        }
        if added == 0 {
            bail!("REDDOG_CA_BUNDLE {path} contains no certificates");
        }
    }
    Ok(roots)
}

fn proxy_from_env() -> Result<Option<(String, u16)>> {
    let raw = ["HTTPS_PROXY", "https_proxy"]
        .iter()
        .find_map(|k| std::env::var(k).ok())
        .filter(|v| !v.trim().is_empty());
    let Some(raw) = raw else { return Ok(None) };
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("HTTPS_PROXY must be an http:// CONNECT proxy, got {raw}"))?;
    let authority = rest.trim_end_matches('/');
    if authority.contains('@') {
        bail!("proxy credentials in HTTPS_PROXY are not supported");
    }
    let (h, p) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("HTTPS_PROXY needs host:port"))?;
    Ok(Some((
        h.to_string(),
        p.parse().context("HTTPS_PROXY port")?,
    )))
}

/// Header names are tokens and values carry no control characters, so a
/// header cannot inject CR/LF into the request.
fn validate_headers(headers: &[(&str, &str)]) -> Result<()> {
    for (k, v) in headers {
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || v.bytes().any(|b| b.is_ascii_control())
        {
            bail!("invalid request header {k}");
        }
    }
    Ok(())
}

impl HttpClient {
    pub fn new(timeout: Duration) -> Result<HttpClient> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("TLS protocol configuration")?
            .with_root_certificates(load_roots()?)
            .with_no_client_auth();
        let no_proxy = ["NO_PROXY", "no_proxy"]
            .iter()
            .find_map(|k| std::env::var(k).ok())
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Ok(HttpClient {
            tls: Arc::new(tls),
            timeout,
            max_body: 64 * 1024 * 1024,
            proxy: proxy_from_env()?,
            no_proxy,
        })
    }

    pub async fn get(&self, url: &str) -> Result<Response> {
        self.get_with(url, &[], self.max_body).await
    }

    /// GET with extra request headers (e.g. registry `Accept`/`Authorization`)
    /// and a per-call response cap. `Authorization` is dropped when a redirect
    /// leaves the original host, so a token never reaches a blob CDN.
    pub async fn get_with(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<Response> {
        validate_headers(headers)?;
        let origin = Url::parse(url)?.host;
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let same_host = Url::parse(&current)?.host == origin;
            let hdrs: Vec<(&str, &str)> = headers
                .iter()
                .copied()
                .filter(|(k, _)| same_host || !k.eq_ignore_ascii_case("authorization"))
                .collect();
            let resp = self.request("GET", &current, None, &hdrs, max_body).await?;
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .header("location")
                    .ok_or_else(|| anyhow!("redirect without Location from {current}"))?;
                current = if loc.starts_with('/') {
                    let u = Url::parse(&current)?;
                    format!("https://{}{loc}", u.authority())
                } else {
                    loc.to_string()
                };
                continue;
            }
            return Ok(resp);
        }
        bail!("too many redirects starting at {url}")
    }

    /// GET that does not follow redirects; a 3xx comes back as the response.
    /// Used where the caller vetted the destination and a redirect would skip
    /// that check (registry token realms).
    pub async fn get_no_redirect(&self, url: &str, max_body: usize) -> Result<Response> {
        self.request("GET", url, None, &[], max_body).await
    }

    pub async fn post_json(&self, url: &str, body: &serde_json::Value) -> Result<Response> {
        self.request(
            "POST",
            url,
            Some(serde_json::to_vec(body)?),
            &[],
            self.max_body,
        )
        .await
    }

    /// POST JSON with extra request headers (API keys, version headers).
    /// Redirects are not followed, so credentials stay with the vetted host.
    pub async fn post_json_with(
        &self,
        url: &str,
        body: &serde_json::Value,
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        validate_headers(headers)?;
        self.request(
            "POST",
            url,
            Some(serde_json::to_vec(body)?),
            headers,
            self.max_body,
        )
        .await
    }

    fn bypass_proxy(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        self.no_proxy
            .iter()
            .any(|n| n == "*" || h == *n || h.ends_with(&format!(".{n}")))
    }

    async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<Vec<u8>>,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<Response> {
        let u = Url::parse(url)?;
        let work = async {
            if u.plain {
                // Loopback only (enforced in Url::parse): never proxied.
                let tcp = TcpStream::connect((u.host.as_str(), u.port))
                    .await
                    .with_context(|| format!("connecting to {}", u.authority()))?;
                return exchange(tcp, method, &u, body.as_deref(), headers, max_body).await;
            }
            let tcp = match &self.proxy {
                Some((ph, pp)) if !self.bypass_proxy(&u.host) => {
                    let mut s = TcpStream::connect((ph.as_str(), *pp))
                        .await
                        .with_context(|| format!("connecting to proxy {ph}:{pp}"))?;
                    connect_tunnel(&mut s, &u).await?;
                    s
                }
                _ => TcpStream::connect((u.host.as_str(), u.port))
                    .await
                    .with_context(|| format!("connecting to {}", u.authority()))?,
            };
            let name = ServerName::try_from(u.host.clone()).context("invalid TLS server name")?;
            let tls = TlsConnector::from(self.tls.clone())
                .connect(name, tcp)
                .await
                .with_context(|| {
                    format!("TLS handshake with {} (certificate validated)", u.host)
                })?;
            exchange(tls, method, &u, body.as_deref(), headers, max_body).await
        };
        tokio::time::timeout(self.timeout, work)
            .await
            .map_err(|_| anyhow!("{method} {url} timed out after {}s", self.timeout.as_secs()))?
            .with_context(|| format!("{method} {url}"))
    }
}

async fn connect_tunnel(s: &mut TcpStream, u: &Url) -> Result<()> {
    let req = format!(
        "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n\r\n",
        format_args!("{}:{}", u.host, u.port)
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await? == 0 || buf.len() > 8192 {
            bail!("proxy closed the CONNECT tunnel");
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        bail!(
            "proxy refused CONNECT: {}",
            head.lines().next().unwrap_or("")
        );
    }
    Ok(())
}

async fn exchange<S>(
    mut stream: S,
    method: &str,
    u: &Url,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
    max_body: usize,
) -> Result<Response>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let accept = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
        .map_or("application/json", |(_, v)| v);
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: reddog/{}\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        u.path,
        u.authority(),
        env!("CARGO_PKG_VERSION")
    );
    // Header names/values were validated by `validate_headers` (no CR/LF injection).
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("accept") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if let Some(b) = body {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > max_body {
                    bail!("response exceeds {max_body} bytes");
                }
            }
            // Many servers close TLS without close_notify; framing below
            // still detects genuinely truncated bodies.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    parse_response(&raw)
}

pub fn parse_response(raw: &[u8]) -> Result<Response> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response (no header terminator)"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("malformed status line `{status_line}`"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let payload = &raw[split + 4..];
    let find = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    if find("content-encoding").is_some_and(|e| !e.eq_ignore_ascii_case("identity")) {
        bail!("server ignored Accept-Encoding: identity");
    }
    let body =
        if find("transfer-encoding").is_some_and(|t| t.to_ascii_lowercase().contains("chunked")) {
            decode_chunked(payload)?
        } else if let Some(len) = find("content-length") {
            let len: usize = len.parse().context("invalid Content-Length")?;
            if payload.len() < len {
                bail!("truncated body: got {} of {len} bytes", payload.len());
            }
            payload[..len].to_vec()
        } else {
            payload.to_vec()
        };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunked body"))?;
        let size_str = String::from_utf8_lossy(&data[..line_end]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid chunk size `{size_hex}`"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            bail!("truncated chunk");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_is_https_only() {
        assert_eq!(
            Url::parse("https://api.osv.dev/v1/querybatch").unwrap(),
            Url {
                host: "api.osv.dev".into(),
                port: 443,
                path: "/v1/querybatch".into(),
                plain: false,
            }
        );
        assert_eq!(Url::parse("https://mirror.corp:8443").unwrap().port, 8443);
        assert!(Url::parse("http://api.osv.dev/").is_err());
        assert!(Url::parse("http://10.0.0.5:8080/").is_err());
        let local = Url::parse("http://127.0.0.1:8080/v1/chat/completions").unwrap();
        assert!(local.plain && local.port == 8080);
        assert_eq!(Url::parse("http://localhost/v1").unwrap().port, 80);
        assert!(Url::parse("https://user:pw@host/").is_err());
    }

    #[test]
    fn decodes_chunked_and_content_length() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, b"hello world");
        let r =
            parse_response(b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (404, &b"abc"[..]));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc").is_err());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel")
                .is_err()
        );
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nx").is_err());
    }
}
