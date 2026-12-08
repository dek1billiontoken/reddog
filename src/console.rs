//! HTTP server shared by the report viewer and the loopback-only scan console.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Args;
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config::Config;
use crate::engine::{self, ScanRequest};
use crate::runner::DockerMode;
use crate::scanners::{Mode, ScannerId};
use crate::web::{self, WebArgs};

const HEADER_LIMIT: usize = 8192;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Args)]
pub struct ConsoleArgs {
    /// The source directory permitted for this console session.
    #[arg(short, long)]
    path: PathBuf,
    /// Confirm that you are authorized to scan this directory.
    #[arg(long)]
    authorized: bool,
    /// Loopback port. Use 0 to select an available port.
    #[arg(long, default_value_t = 8765)]
    port: u16,
    /// Directory for JSON, SARIF and HTML reports.
    #[arg(short, long, default_value = "reddog-reports")]
    out_dir: PathBuf,
    /// Policy file (defaults to ./reddog.toml if present).
    #[arg(long)]
    config: Option<PathBuf>,
}

struct Console {
    authority: String,
    origin: String,
    page: String,
    request: ScanRequest,
    config: Config,
    scan_slot: Semaphore,
}

pub async fn serve_web(args: WebArgs) -> Result<()> {
    let listener = TcpListener::bind(args.bind)
        .await
        .context("bind read-only report dashboard")?;
    let page = web::render(None);
    eprintln!("reddog web: http://{}", listener.local_addr()?);
    serve_http(listener, &page, None).await
}

pub async fn serve(args: ConsoleArgs) -> Result<()> {
    if !args.authorized {
        bail!("console requires --authorized for the source directory");
    }
    let path = args
        .path
        .canonicalize()
        .context("resolve source directory")?;
    if !path.is_dir() {
        bail!("source path {} is not a directory", path.display());
    }
    let mut request = ScanRequest::defaults(Mode::Code);
    request.paths = vec![path];
    request.out_dir = args.out_dir;
    request.offline = true;
    request.docker = DockerMode::Never;
    request.quiet = true;
    request.only = vec![
        ScannerId::Secrets,
        ScannerId::Sast,
        ScannerId::Iac,
        ScannerId::Deps,
        ScannerId::License,
        ScannerId::Sbom,
    ];
    let config = crate::load_config(args.config.as_deref())?;
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, args.port))
        .await
        .context("bind console on IPv4 loopback")?;
    let authority = listener.local_addr()?.to_string();
    let state = Console {
        origin: format!("http://{authority}"),
        authority,
        page: web::render(Some(&request.paths[0])),
        request,
        config,
        scan_slot: Semaphore::new(1),
    };
    eprintln!("reddog console: {}", state.origin);
    serve_http(listener, &state.page, Some(&state)).await
}

async fn serve_http(listener: TcpListener, page: &str, console: Option<&Console>) -> Result<()> {
    let mut connections = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < 16 => {
                let (stream, _) = accepted?;
                connections.push(handle(stream, page, console));
            }
            _ = connections.next(), if !connections.is_empty() => {}
        }
    }
}

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    headers: HashMap<String, &'a str>,
}

fn parse_request(head: &str) -> Result<Request<'_>> {
    let mut lines = head.split("\r\n");
    let start = lines.next().context("missing request line")?;
    let mut parts = start.split(' ');
    let method = parts.next().context("missing method")?;
    let path = parts.next().context("missing request target")?;
    if parts.next() != Some("HTTP/1.1") || parts.next().is_some() {
        bail!("invalid request line");
    }
    let mut headers = HashMap::new();
    for line in lines {
        let (key, value) = line.split_once(':').context("invalid header")?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            bail!("invalid header name");
        }
        if headers
            .insert(key.to_ascii_lowercase(), value.trim())
            .is_some()
        {
            bail!("duplicate header");
        }
    }
    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|value| *value != "0")
    {
        bail!("unexpected request body");
    }
    Ok(Request {
        method,
        path,
        headers,
    })
}

async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let size = stream.read(&mut buffer).await?;
        if size == 0 {
            bail!("connection closed before request headers");
        }
        data.extend_from_slice(&buffer[..size]);
        if let Some(end) = data.windows(4).position(|chunk| chunk == b"\r\n\r\n") {
            if end > HEADER_LIMIT || end + 4 != data.len() {
                bail!("unexpected bytes in request");
            }
            data.truncate(end);
            return Ok(data);
        }
        if data.len() > HEADER_LIMIT + 3 {
            bail!("request headers too large");
        }
    }
}

async fn response(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) -> Result<()> {
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; \
         img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
        body.len()
    );
    timeout(IO_TIMEOUT, async {
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await
    })
    .await??;
    Ok(())
}

async fn json_response(
    stream: &mut TcpStream,
    status: &str,
    data: serde_json::Value,
) -> Result<()> {
    response(
        stream,
        status,
        "application/json",
        &serde_json::to_vec(&data)?,
    )
    .await
}

async fn handle(mut stream: TcpStream, page: &str, console: Option<&Console>) -> Result<()> {
    let bytes = timeout(IO_TIMEOUT, read_head(&mut stream)).await?;
    let request = bytes
        .as_ref()
        .ok()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|head| parse_request(head).ok());
    let Some(request) = request else {
        return json_response(
            &mut stream,
            "400 Bad Request",
            json!({"error": "Invalid request"}),
        )
        .await;
    };
    if console.is_some_and(|state| request.headers.get("host") != Some(&state.authority.as_str())) {
        return json_response(
            &mut stream,
            "403 Forbidden",
            json!({"error": "Invalid Host"}),
        )
        .await;
    }
    if request.method == "GET" {
        if request.path == "/" {
            return response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                page.as_bytes(),
            )
            .await;
        }
        if let Some((kind, bytes)) = web::asset(request.path) {
            return response(&mut stream, "200 OK", kind, bytes).await;
        }
    }
    match (request.method, request.path, console) {
        ("GET", "/api/session", Some(state)) => {
            let path = state.request.paths[0].display().to_string();
            json_response(&mut stream, "200 OK", json!({ "path": path })).await
        }
        ("POST", "/api/scan", Some(state)) => {
            if request.headers.get("origin") != Some(&state.origin.as_str())
                || request.headers.get("x-reddog-console") != Some(&"1")
            {
                return json_response(
                    &mut stream,
                    "403 Forbidden",
                    json!({"error": "Invalid scan origin"}),
                )
                .await;
            }
            let Ok(_permit) = state.scan_slot.try_acquire() else {
                return json_response(
                    &mut stream,
                    "409 Conflict",
                    json!({"error": "A scan is already running"}),
                )
                .await;
            };
            match engine::execute(state.request.clone(), &state.config).await {
                Ok(output) => {
                    json_response(&mut stream, "200 OK", json!({
                        "report": output.report, "written": output.written, "warnings": output.warnings
                    })).await
                }
                Err(error) => {
                    json_response(&mut stream, "500 Internal Server Error", json!({"error": format!("{error:#}")})).await
                }
            }
        }
        _ => {
            json_response(
                &mut stream,
                "404 Not Found",
                json!({"error": "Unknown route"}),
            )
            .await
        }
    }
}
