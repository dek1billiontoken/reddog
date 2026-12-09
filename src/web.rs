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
    /// Directory holding saved `<scan-id>/reddog-report.json` reports to list in the viewer.
    #[arg(long, default_value = "reddog-reports")]
    pub reports_dir: std::path::PathBuf,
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
          <div class="console-head"><h2 id="scan-heading">สแกน</h2><code id="source-path">{}</code></div>
          <form id="scan-form" class="scan-form">
            <fieldset>
              <legend>โหมด</legend>
              <label><input type="radio" name="mode" value="code" checked> code — ซอร์สโค้ด</label>
              <label class="needs-targets"><input type="radio" name="mode" value="host"> host — เครื่อง/บริการ</label>
              <label><input type="radio" name="mode" value="network"> network — การตั้งค่าเครือข่ายเครื่องนี้</label>
              <label class="needs-targets"><input type="radio" name="mode" value="all"> all — ทั้งหมด</label>
            </fieldset>
            <fieldset id="targets-box" hidden>
              <legend>เป้าหมายที่อนุญาต (--target)</legend>
              <div id="targets"></div>
              <label>พอร์ต <input id="ports" type="text" value="top" maxlength="200" placeholder="top, all หรือ 22,80,8000-8100"></label>
            </fieldset>
            <fieldset>
              <legend>ตัวสแกน <button id="scanners-all" type="button" class="secondary small">ทั้งหมดในโหมดนี้</button> <button id="scanners-none" type="button" class="secondary small">ล้าง</button></legend>
              <div id="scanners" class="scanner-grid"></div>
              <p class="muted">ไม่เลือกเลย = ใช้ค่าเริ่มต้นของโหมด</p>
            </fieldset>
            <fieldset>
              <legend>ตัวเลือก</legend>
              <label><input id="online" type="checkbox"> ดึงข้อมูลช่องโหว่ออนไลน์ (OSV, KEV, EPSS)</label>
              <label><input id="external" type="checkbox"> ใช้เครื่องมือภายนอก (Semgrep, Trivy, Gitleaks, nmap, Nuclei)</label>
              <label><input id="include-ignored" type="checkbox"> รวมไฟล์ที่ .gitignore ไว้</label>
              <label><input id="fail-on-kev" type="checkbox"> gate ล้มเมื่อพบช่องโหว่ใน CISA KEV</label>
              <label>gate ล้มตั้งแต่ระดับ <select id="fail-on"><option value="">ไม่ใช้</option><!-- severity options --></select></label>
              <label>ความลึกประวัติ git <input id="git-depth" type="number" min="0" max="100000" value="1000"></label>
              <label>รูปแบบ SBOM <select id="sbom-format"><option value="cyclonedx">CycloneDX</option><option value="spdx-json">SPDX JSON</option></select></label>
              <label>baseline <select id="baseline"><option value="">ไม่ใช้</option></select></label>
            </fieldset>
            <div class="command-box"><span class="muted">คำสั่งเทียบเท่า</span><code id="command"></code><button id="copy-command" type="button" class="secondary small">คัดลอก</button></div>
            <button id="scan" type="submit">เริ่มสแกน</button>
          </form>
          <p id="scan-status" role="status"></p><ul id="scan-output"></ul>
        </section>
        <section id="tools" class="panel" aria-labelledby="tools-heading">
          <h2 id="tools-heading">รายงานที่บันทึกไว้</h2>
          <table class="saved"><thead><tr><th>scan</th><th>โหมด</th><th>เปิดอยู่</th><th>gate</th><th></th></tr></thead><tbody id="saved-reports"></tbody></table>
          <div class="tool-row">
            <label>เทียบ (diff) <select id="diff-base"></select> → <select id="diff-head"></select></label>
            <button id="diff" type="button" class="secondary">เทียบ</button>
            <button id="trend" type="button" class="secondary">แนวโน้ม / MTTR</button>
          </div>
          <div id="tool-output"></div>
        </section>"#,
            escape(&path.to_string_lossy())
        )
    });

    PAGE.replace("<!-- severity options -->", &severity_options)
        .replace("<!-- scan console -->", &console.as_deref().unwrap_or_default().replace("<!-- severity options -->", &severity_options))
        .replace("<!-- example action -->", "<button id=\"example\" class=\"hero-action\" type=\"button\">เปิดรายงานตัวอย่าง <span class=\"chevron\" aria-hidden=\"true\"></span></button>")
        .replace("<!-- example report -->", &format!("<template id=\"example-report\">{}</template>", escape(&demo)))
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
