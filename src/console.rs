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
use crate::console_api::{self, ScanOptions, Session};
use crate::engine;
use crate::web::{self, WebArgs};

const HEADER_LIMIT: usize = 8192;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_LIMIT: usize = 16 * 1024;

#[derive(Args)]
pub struct ConsoleArgs {
    /// The source directory permitted for this console session.
    #[arg(short, long, default_value = ".")]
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
    /// Host, IP or CIDR the page may scan in host / all mode (repeatable).
    /// Without it the console scans source code only.
    #[arg(short, long = "target")]
    targets: Vec<String>,
}

struct Console {
    authority: String,
    origin: String,
    page: String,
    session: Session,
    config: Config,
    scan_slot: Semaphore,
}

pub async fn serve_web(args: WebArgs) -> Result<()> {
    let listener = TcpListener::bind(args.bind)
        .await
        .context("bind read-only report dashboard")?;
    let page = web::render(None);
    eprintln!("reddog web: http://{}", listener.local_addr()?);
    serve_http(listener, &page, None, Some(&args.reports_dir)).await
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
    let session = Session {
        path,
        targets: args.targets,
        out_dir: args.out_dir,
    };
    let config = crate::load_config(args.config.as_deref())?;
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, args.port))
        .await
        .context("bind console on IPv4 loopback")?;
    let authority = listener.local_addr()?.to_string();
    let state = Console {
        origin: format!("http://{authority}"),
        authority,
        page: web::render(Some(&session.path)),
        session,
        config,
        scan_slot: Semaphore::new(1),
    };
    eprintln!("reddog console: {}", state.origin);
    serve_http(listener, &state.page, Some(&state), None).await
}

async fn serve_http(
    listener: TcpListener,
    page: &str,
    console: Option<&Console>,
    reports_dir: Option<&std::path::Path>,
) -> Result<()> {
    let mut connections = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < 16 => {
                let (stream, _) = accepted?;
                connections.push(handle(stream, page, console, reports_dir));
            }
            _ = connections.next(), if !connections.is_empty() => {}
        }
    }
}

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    headers: HashMap<String, &'a str>,
    length: usize,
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
    if headers.contains_key("transfer-encoding") {
        bail!("unexpected request body");
    }
    let length = match headers.get("content-length") {
        None => 0,
        Some(v) => v.parse::<usize>().context("invalid content-length")?,
    };
    if length > 0 && method != "POST" {
        bail!("unexpected request body");
    }
    if length > BODY_LIMIT {
        bail!("request body too large");
    }
    Ok(Request {
        method,
        path,
        headers,
        length,
    })
}

/// Request head, plus any body bytes read along with it.
async fn read_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut data = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let size = stream.read(&mut buffer).await?;
        if size == 0 {
            bail!("connection closed before request headers");
        }
        data.extend_from_slice(&buffer[..size]);
        if let Some(end) = data.windows(4).position(|chunk| chunk == b"\r\n\r\n") {
            if end > HEADER_LIMIT || data.len() - (end + 4) > BODY_LIMIT {
                bail!("request too large");
            }
            let body = data.split_off(end + 4);
            data.truncate(end);
            return Ok((data, body));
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

async fn handle(
    mut stream: TcpStream,
    page: &str,
    console: Option<&Console>,
    reports_dir: Option<&std::path::Path>,
) -> Result<()> {
    let read = timeout(IO_TIMEOUT, read_head(&mut stream)).await?;
    let (head, mut body) = read.unwrap_or_default();
    let request = std::str::from_utf8(&head)
        .ok()
        .and_then(|head| parse_request(head).ok());
    let request = match request {
        Some(r) if body.len() <= r.length => {
            let mut rest = vec![0; r.length - body.len()];
            if timeout(IO_TIMEOUT, stream.read_exact(&mut rest))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                body.extend_from_slice(&rest);
                Some(r)
            } else {
                None
            }
        }
        _ => None,
    };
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
    let (route, params) = console_api::query(request.path);
    let param = |k: &str| {
        params
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| *v)
            .unwrap_or("")
    };
    let ro_dir = console.map(|c| c.session.out_dir.as_path()).or(reports_dir);
    if request.method == "GET"
        && console.is_none()
        && let Some(dir) = ro_dir
    {
        match route {
            "/api/reports" => {
                return json_response(&mut stream, "200 OK", json!(console_api::list_reports(dir)))
                    .await;
            }
            "/api/report" => {
                return tool(
                    &mut stream,
                    console_api::load(dir, param("id")).map(|r| json!(r)),
                )
                .await;
            }
            "/api/vex" => {
                return tool(
                    &mut stream,
                    console_api::load(dir, param("id"))
                        .map(|r| crate::vex::build(&r, "reddog web")),
                )
                .await;
            }
            "/api/diff" => {
                let result = console_api::load(dir, param("base")).and_then(|b| {
                    let h = console_api::load(dir, param("head"))?;
                    Ok(serde_json::to_value(engine::diff(&b, &h))?)
                });
                return tool(&mut stream, result).await;
            }
            _ => {}
        }
    }
    match (request.method, route, console) {
        ("GET", "/api/session", Some(state)) => {
            let s = &state.session;
            json_response(
                &mut stream,
                "200 OK",
                json!({
                    "path": s.path.display().to_string(),
                    "targets": s.targets,
                    "out_dir": s.out_dir.display().to_string(),
                    "scanners": console_api::scanners(),
                    "reports": console_api::list_reports(&s.out_dir),
                }),
            )
            .await
        }
        ("GET", "/api/reports", Some(state)) => {
            json_response(
                &mut stream,
                "200 OK",
                json!(console_api::list_reports(&state.session.out_dir)),
            )
            .await
        }
        ("GET", "/api/report", Some(state)) => {
            tool(
                &mut stream,
                console_api::load(&state.session.out_dir, param("id")).map(|r| json!(r)),
            )
            .await
        }
        ("GET", "/api/vex", Some(state)) => {
            tool(
                &mut stream,
                console_api::load(&state.session.out_dir, param("id"))
                    .map(|r| crate::vex::build(&r, "reddog console")),
            )
            .await
        }
        ("GET", "/api/diff", Some(state)) => {
            let out = &state.session.out_dir;
            let result = console_api::load(out, param("base")).and_then(|b| {
                let h = console_api::load(out, param("head"))?;
                Ok(serde_json::to_value(engine::diff(&b, &h))?)
            });
            tool(&mut stream, result).await
        }
        ("GET", "/api/trend", Some(state)) => {
            let out = &state.session.out_dir;
            let ids: Vec<String> = console_api::list_reports(out)
                .iter()
                .filter_map(|r| r["id"].as_str().map(String::from))
                .collect();
            let result = ids
                .iter()
                .map(|id| console_api::load(out, id))
                .collect::<Result<Vec<_>>>()
                .and_then(|reports| Ok(serde_json::to_value(crate::trend::compute(reports))?));
            tool(&mut stream, result).await
        }
        ("POST", "/api/command", Some(state)) => {
            match serde_json::from_slice::<ScanOptions>(&body) {
                Ok(opts) => {
                    let valid = console_api::build_request(&state.session, &opts)
                        .err()
                        .map(|e| format!("{e:#}"));
                    json_response(
                        &mut stream,
                        "200 OK",
                        json!({
                            "command": console_api::cli_command(&state.session, &opts),
                            "error": valid,
                        }),
                    )
                    .await
                }
                Err(e) => {
                    json_response(
                        &mut stream,
                        "400 Bad Request",
                        json!({"error": e.to_string()}),
                    )
                    .await
                }
            }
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
            let opts: ScanOptions = if body.is_empty() {
                ScanOptions::default()
            } else {
                match serde_json::from_slice(&body) {
                    Ok(o) => o,
                    Err(e) => {
                        return json_response(
                            &mut stream,
                            "400 Bad Request",
                            json!({"error": e.to_string()}),
                        )
                        .await;
                    }
                }
            };
            let scan = match console_api::build_request(&state.session, &opts) {
                Ok(r) => r,
                Err(e) => {
                    return json_response(
                        &mut stream,
                        "400 Bad Request",
                        json!({"error": format!("{e:#}")}),
                    )
                    .await;
                }
            };
            let Ok(_permit) = state.scan_slot.try_acquire() else {
                return json_response(
                    &mut stream,
                    "409 Conflict",
                    json!({"error": "A scan is already running"}),
                )
                .await;
            };
            match engine::execute(scan, &state.config).await {
                Ok(output) => {
                    json_response(&mut stream, "200 OK", json!({
                        "report": output.report, "written": output.written, "warnings": output.warnings,
                        "command": console_api::cli_command(&state.session, &opts),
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

async fn tool(stream: &mut TcpStream, result: Result<serde_json::Value>) -> Result<()> {
    match result {
        Ok(v) => json_response(stream, "200 OK", v).await,
        Err(e) => {
            json_response(
                stream,
                "400 Bad Request",
                json!({"error": format!("{e:#}")}),
            )
            .await
        }
    }
}
