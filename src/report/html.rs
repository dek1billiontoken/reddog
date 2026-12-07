//! Self-contained HTML report (no external assets, works offline and in
//! air-gapped environments). All report data is HTML-escaped.

use html_escape::encode_text as esc;

use crate::model::{FindingStatus, Priority, Report, RunStatus, Severity};

const STYLE: &str = r#"
:root{--bg:#f7f7f8;--fg:#1b1d22;--muted:#5f6573;--card:#fff;--line:#e3e5ea;
--crit:#9b1c31;--high:#c2410c;--med:#a16207;--low:#2563eb;--info:#64748b}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--fg:#e8eaee;--muted:#9aa1ad;--card:#1b1e23;--line:#2c3038;
--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#60a5fa;--info:#94a3b8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.meta{color:var(--muted);font-size:13px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}.card b{display:block;font-size:24px}
.sev{font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.04em}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--info)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600}
td.loc{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
details summary{cursor:pointer}details p{margin:6px 0;color:var(--muted);white-space:pre-wrap}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}input,select{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
.tag{font-size:11px;border:1px solid var(--line);border-radius:4px;padding:1px 5px;color:var(--muted)}
.prio{font-weight:700;font-size:11px;text-transform:uppercase;letter-spacing:.04em;padding:1px 6px;border-radius:4px;border:1px solid var(--line)}
.prio.now{color:#fff;background:var(--crit);border-color:var(--crit)}
.prio.soon{color:var(--high);border-color:var(--high)}
.prio.track{color:var(--muted)}
.wrap{overflow-x:auto}
"#;

const SCRIPT: &str = r#"
const q=document.getElementById('q'),s=document.getElementById('sev'),st=document.getElementById('st');
const pr=document.getElementById('pr'),dup=document.getElementById('dup');
const order={info:0,low:1,medium:2,high:3,critical:4};
function apply(){const t=q.value.toLowerCase(),min=order[s.value],state=st.value,prio=pr.value,hideDup=dup.checked;
document.querySelectorAll('#findings tbody tr').forEach(r=>{const ok=r.textContent.toLowerCase().includes(t)
&&order[r.dataset.sev]>=min&&(state==='all'||r.dataset.state===state)
&&(prio==='all'||r.dataset.prio===prio)&&(!hideDup||r.dataset.dup!=='1');r.style.display=ok?'':'none';});}
[q,s,st,pr,dup].forEach(e=>e.addEventListener('input',apply));apply();
"#;

pub fn render(r: &Report) -> String {
    let mut h = String::with_capacity(64 * 1024);
    h.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str("<title>Vulnerability Assessment Report</title><style>");
    h.push_str(STYLE);
    h.push_str("</style></head><body><main>");
    h.push_str("<h1>Vulnerability Assessment Report</h1>");
    h.push_str(&format!(
        "<div class=\"meta\">Mode <b>{}</b> · scan {} · {} → {} · reddog {}</div>",
        esc(&r.mode),
        esc(&r.scan_id),
        r.started_at.format("%Y-%m-%d %H:%M:%S UTC"),
        r.finished_at.format("%H:%M:%S UTC"),
        esc(&r.version)
    ));
    h.push_str(&format!(
        "<div class=\"meta\">Scope: {}</div>",
        esc(&r.targets.join(", "))
    ));

    h.push_str("<div class=\"cards\">");
    for sev in Severity::ALL_DESC {
        h.push_str(&format!(
            "<div class=\"card\"><span class=\"sev {0}\">{0}</span><b>{1}</b></div>",
            sev.as_str(),
            r.summary.by_severity.get(&sev).copied().unwrap_or(0)
        ));
    }
    h.push_str(&format!(
        "<div class=\"card\"><span class=\"sev info\">suppressed / baseline</span><b>{} / {}</b></div>",
        r.summary.suppressed, r.summary.baseline
    ));
    h.push_str(&format!(
        "<div class=\"card\"><span class=\"prio now\">now</span><b>{}</b></div>",
        r.summary
            .by_priority
            .get(&Priority::Now)
            .copied()
            .unwrap_or(0)
    ));
    h.push_str(&format!(
        "<div class=\"card\"><span class=\"prio soon\">soon</span><b>{}</b></div>",
        r.summary
            .by_priority
            .get(&Priority::Soon)
            .copied()
            .unwrap_or(0)
    ));
    h.push_str(&format!(
        "<div class=\"card\"><span class=\"prio track\">duplicates</span><b>{}</b></div></div>",
        r.summary.duplicates
    ));

    h.push_str("<h2>Scanner coverage</h2><div class=\"wrap\"><table><thead><tr><th>Scanner</th><th>Engine</th><th>Status</th><th>Findings</th><th>Duration</th></tr></thead><tbody>");
    for run in &r.runs {
        let status = match &run.status {
            RunStatus::Completed => "completed".to_string(),
            RunStatus::Partial { errors } => format!("partial: {}", errors.join("; ")),
            RunStatus::Skipped { reason } => format!("skipped: {reason}"),
            RunStatus::Failed { error } => format!("failed: {error}"),
        };
        let status = if run.artifacts.is_empty() {
            status
        } else {
            let names: Vec<&str> = run
                .artifacts
                .iter()
                .map(|a| a.rsplit(['/', '\\']).next().unwrap_or(a))
                .collect();
            format!("{status} — {}", names.join(", "))
        };
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"loc\">{}</td><td>{}</td><td>{}</td><td>{:.1}s</td></tr>",
            esc(&run.scanner),
            esc(&run.engine),
            esc(&status),
            run.findings,
            run.duration_ms as f64 / 1000.0
        ));
    }
    h.push_str("</tbody></table></div>");

    if !r.upgrades.is_empty() {
        h.push_str("<h2>Upgrade plan</h2><div class=\"wrap\"><table><thead><tr><th>Component</th><th>Current</th><th>Upgrade to</th><th>Resolves</th><th>No fix yet</th><th>Severity</th><th>Source</th></tr></thead><tbody>");
        for u in &r.upgrades {
            let target = match (u.recommended.as_deref(), u.verified) {
                (None, _) => "—".to_string(),
                (Some(v), Some(true)) => format!("{v} (no known advisories)"),
                (Some(v), Some(false)) => format!(
                    "{v} (still affected: {})",
                    u.recommended_advisories.join(", ")
                ),
                (Some(v), None) => v.to_string(),
            };
            let kev = if u.kev { " (KEV)" } else { "" };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td><b>{}</b></td><td>{}</td><td>{}</td><td>{}{}</td><td class=\"loc\">{}</td></tr>",
                esc(&u.package),
                esc(&u.current),
                esc(&target),
                esc(&u.resolves.join(", ")),
                esc(&u.unresolved.join(", ")),
                esc(u.max_severity.as_str()),
                kev,
                esc(&u.source)
            ));
        }
        h.push_str("</tbody></table></div>");
    }

    h.push_str("<h2>Findings</h2><div class=\"controls\">");
    h.push_str("<input id=\"q\" type=\"search\" placeholder=\"Filter text, CVE, host, file…\" aria-label=\"Filter\">");
    h.push_str("<select id=\"sev\" aria-label=\"Minimum severity\"><option value=\"info\">All severities</option><option value=\"low\">Low+</option><option value=\"medium\" selected>Medium+</option><option value=\"high\">High+</option><option value=\"critical\">Critical</option></select>");
    h.push_str("<select id=\"st\" aria-label=\"Status\"><option value=\"active\" selected>Active</option><option value=\"suppressed\">Suppressed</option><option value=\"baseline\">Baseline</option><option value=\"all\">All</option></select>");
    h.push_str("<select id=\"pr\" aria-label=\"Priority\"><option value=\"all\" selected>All priorities</option><option value=\"now\">Now</option><option value=\"soon\">Soon</option><option value=\"track\">Track</option></select>");
    h.push_str(
        "<label class=\"tag\"><input id=\"dup\" type=\"checkbox\" checked> Hide duplicates</label>",
    );
    h.push_str("</div><div class=\"wrap\"><table id=\"findings\"><thead><tr><th>Severity</th><th>Priority</th><th>Finding</th><th>Location</th><th>Scanner</th></tr></thead><tbody>");
    for f in &r.findings {
        let state = match &f.status {
            None => "active",
            Some(FindingStatus::Suppressed { .. }) => "suppressed",
            Some(FindingStatus::Baseline) => "baseline",
        };
        let priority = f
            .triage
            .as_ref()
            .map(|t| t.priority)
            .unwrap_or(Priority::Track);
        let priority_tag = format!(
            "<span class=\"prio {}\">{}</span>",
            priority.as_str(),
            priority.as_str()
        );
        h.push_str(&format!(
            "<tr data-sev=\"{0}\" data-state=\"{1}\" data-prio=\"{3}\" data-dup=\"{5}\"><td><span class=\"sev {0}\">{0}</span></td><td>{4}</td><td><details><summary>{2}</summary>",
            f.severity.as_str(),
            state,
            esc(&f.title),
            priority.as_str(),
            priority_tag,
            if f.duplicate_of.is_some() { "1" } else { "0" }
        ));
        if let Some(triage) = &f.triage
            && !triage.reasons.is_empty()
        {
            h.push_str(&format!(
                "<p><b>Why:</b> {}</p>",
                esc(&triage.reasons.join(", "))
            ));
        }
        if let Some(r) = &f.reachability {
            let status = serde_json::to_value(r.status)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            h.push_str(&format!(
                "<p><b>Reachability:</b> <span class=\"tag\">{}</span> {}</p>",
                esc(&status),
                esc(&r.evidence.join(", "))
            ));
        }
        if let Some(r) = &f.ai_review {
            let word = |v: serde_json::Result<serde_json::Value>| {
                v.ok()
                    .and_then(|v| v.as_str().map(String::from))
                    .unwrap_or_default()
            };
            h.push_str(&format!(
                "<p><b>AI review:</b> <span class=\"tag\">{} · {}</span> {} <span class=\"muted\">({})</span></p>",
                esc(&word(serde_json::to_value(r.verdict))),
                esc(&word(serde_json::to_value(r.confidence))),
                esc(&r.rationale),
                esc(&r.model)
            ));
            for op in &r.opinions {
                h.push_str(&format!(
                    "<p class=\"muted\">&nbsp;&nbsp;{}: {} · {} — {}</p>",
                    esc(&op.model),
                    esc(&word(serde_json::to_value(op.verdict))),
                    esc(&word(serde_json::to_value(op.confidence))),
                    esc(&op.rationale)
                ));
            }
        }
        if let Some(primary) = &f.duplicate_of {
            h.push_str(&format!(
                "<p><b>Duplicate of:</b> <span class=\"tag\">fp {}</span></p>",
                esc(primary)
            ));
        }
        if !f.description.is_empty() {
            h.push_str(&format!("<p>{}</p>", esc(&f.description)));
        }
        if let Some(rem) = &f.remediation {
            h.push_str(&format!("<p><b>Fix:</b> {}</p>", esc(rem)));
        }
        if let Some(FindingStatus::Suppressed { reason }) = &f.status {
            h.push_str(&format!("<p><b>Suppressed:</b> {}</p>", esc(reason)));
        }
        for reference in f
            .references
            .iter()
            .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        {
            let u = html_escape::encode_double_quoted_attribute(reference);
            h.push_str(&format!(
                "<p><a href=\"{u}\" rel=\"noopener noreferrer\" target=\"_blank\">{}</a></p>",
                esc(reference)
            ));
        }
        h.push_str(&format!(
            "<p><span class=\"tag\">{}</span> <span class=\"tag\">fp {}</span></p></details></td>",
            esc(&f.rule_id),
            esc(&f.fingerprint)
        ));
        h.push_str(&format!(
            "<td class=\"loc\">{}</td><td>{}</td></tr>",
            esc(&f.location.to_string()),
            esc(&f.scanner)
        ));
    }
    h.push_str("</tbody></table></div></main><script>");
    h.push_str(SCRIPT);
    h.push_str("</script></body></html>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding, Location, Summary};

    #[test]
    fn escapes_untrusted_content() {
        let f = Finding::new(
            "web",
            "x",
            Category::Misconfiguration,
            Severity::High,
            "<script>alert(1)</script>",
            Location::Network {
                host: "h".into(),
                port: Some(80),
                service: None,
            },
        )
        .references(["javascript:alert(1)", "https://ok.example/\"x"]);
        let findings = vec![f];
        let report = Report {
            tool: "reddog".into(),
            version: "0".into(),
            scan_id: "id".into(),
            mode: "host".into(),
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            targets: vec!["h".into()],
            runs: vec![],
            summary: Summary::from_findings(&findings),
            findings,
            gate: None,
            upgrades: Vec::new(),
            license_obligations: None,
        };
        let html = render(&report);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("href=\"javascript:"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("example/\"x\""));
    }
}
