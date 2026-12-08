use std::net::SocketAddr;
use std::path::Path;

use clap::Args;
use html_escape::encode_text as escape;

use crate::model::{
    Category, Finding, Location, Priority, Report, RunStatus, ScannerRun, Severity, Summary, Triage,
};

const PAGE: &str = include_str!("../web/index.html");

#[derive(Args)]
pub struct WebArgs {
    /// Address and port for the read-only report viewer.
    #[arg(long, default_value = "127.0.0.1:3000")]
    pub bind: SocketAddr,
}

pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/style.css" => Some((
            "text/css; charset=utf-8",
            include_bytes!("../web/style.css"),
        )),
        "/report.js" => Some((
            "text/javascript; charset=utf-8",
            include_bytes!("../web/report.js"),
        )),
        "/assets/reddog.png" => Some(("image/png", include_bytes!("../assets/reddog.png"))),
        _ => None,
    }
}

pub fn render(source: Option<&Path>) -> String {
    let severity_options = Severity::ALL_DESC
        .map(|severity| {
            let label = severity.as_str();
            format!("<option value=\"{label}\">{label}</option>")
        })
        .concat();
    let demo = serde_json::to_string(&example_report()).expect("example report is serializable");
    let console = source.map(|path| {
        format!(
            r#"
        <section id="console" class="panel console" aria-labelledby="scan-heading">
          <div><h2 id="scan-heading">สแกนซอร์สโค้ด</h2><code id="source-path">{}</code></div>
          <button id="scan" type="button">เริ่มสแกน</button>
          <p id="scan-status" role="status"></p><ul id="scan-output"></ul>
        </section>"#,
            escape(&path.to_string_lossy())
        )
    });

    PAGE.replace("<!-- severity options -->", &severity_options)
        .replace("<!-- example action -->", "<button id=\"example\" class=\"hero-action\" type=\"button\">เปิดรายงานตัวอย่าง <span class=\"chevron\" aria-hidden=\"true\"></span></button>")
        .replace("<!-- example report -->", &format!("<template id=\"example-report\">{}</template>", escape(&demo)))
        .replace("<!-- scan console -->", console.as_deref().unwrap_or_default())
}

fn example_report() -> Report {
    let mut package = Finding::new(
        "deps",
        "DEMO-001",
        Category::Vulnerability,
        Severity::High,
        "ไลบรารีตัวอย่างมีเวอร์ชันที่ต้องอัปเกรด",
        Location::Package {
            name: "example-parser".into(),
            version: "1.2.0".into(),
            target: "Cargo.lock".into(),
        },
    )
    .description("รายการสมมติสำหรับทดลองเปิดแผนอัปเกรดในรายงาน");
    package.remediation = Some("อัปเกรดเป็น 1.2.1 แล้วรันทดสอบโปรเจกต์".into());
    package.fixed_versions = vec!["1.2.1".into()];
    package.ecosystem = Some("crates.io".into());
    package.triage = Some(Triage {
        priority: Priority::Now,
        actionable: true,
        reasons: vec![],
    });

    let configuration = Finding::new(
        "iac",
        "DEMO-002",
        Category::Misconfiguration,
        Severity::Medium,
        "ควรตรวจทานสิทธิ์ของบัญชีบริการ",
        Location::File {
            path: "deploy/service.toml".into(),
            line: Some(12),
        },
    )
    .description("รายการสมมติสำหรับทดลองค้นหาตามชื่อไฟล์และระดับความรุนแรง");
    let findings = vec![package, configuration];
    let time = chrono::DateTime::UNIX_EPOCH;
    Report {
        tool: "reddog".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        scan_id: "example".into(),
        mode: "code".into(),
        started_at: time,
        finished_at: time,
        targets: vec!["example-project".into()],
        runs: ["deps", "iac"]
            .map(|scanner| ScannerRun {
                scanner: scanner.into(),
                engine: "example".into(),
                status: RunStatus::Completed,
                duration_ms: 0,
                findings: 1,
                artifacts: vec![],
            })
            .into(),
        summary: Summary::from_findings(&findings),
        upgrades: crate::report::upgrade::plan(&findings),
        findings,
        gate: None,
        license_obligations: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_loopback_console_renders_scan_controls() {
        let viewer = render(None);
        assert!(!viewer.contains("id=\"scan\""));
        assert!(viewer.contains("id=\"example-report\""));

        let console = render(Some(Path::new("<example>&")));
        assert!(console.contains("id=\"scan\""));
        assert!(console.contains("&lt;example&gt;&amp;"));
        assert!(!console.contains("<example>"));
    }
}
