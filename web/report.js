"use strict";

const levels = ["critical", "high", "medium", "low", "info"];
const get = (id) => document.getElementById(id);
const filters = ["search", "severity", "status"].map(get);
let findings = [];
let loadId = 0;

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function badge(level, text = level) {
  return element("span", text, `badge ${levels.includes(level) ? level : ""}`);
}

function locationText(location) {
  if (location?.path) {
    return [location.path, location.line].filter(Boolean).join(":");
  }
  if (location?.host) {
    return [location.host, location.port].filter(Boolean).join(":");
  }
  if (location?.name) {
    return [location.target, [location.name, location.version].filter(Boolean).join("@")].filter(Boolean).join(" · ");
  }
  return "";
}

function renderFindings() {
  const [search, severity, status] = filters.map((input) => input.value);
  const terms = search.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches = findings.filter((finding) =>
    (!severity || finding.level === severity) &&
    (!status || finding.state === status) &&
    terms.every((term) => finding.searchText.includes(term)));
  const rows = document.createDocumentFragment();
  for (const item of matches) {
    const { raw, level, state, location } = item;
    const details = element("details", "");
    const summary = element("summary", "");
    summary.append(badge(level), raw.title);
    details.append(summary);
    const identifiers = [raw.scanner, raw.rule_id, location, state, ...item.cves];
    if (raw.exploit?.kev === true) identifiers.push("CISA KEV");
    details.append(element("p", identifiers.filter(Boolean).join(" · "), "muted"));
    if (raw.description) details.append(element("p", raw.description, "detail-text"));
    if (raw.remediation) {
      details.append(element("strong", "วิธีแก้ไข"), element("p", raw.remediation, "detail-text"));
    }
    if (raw.status?.reason) details.append(element("p", raw.status.reason, "detail-text"));
    rows.append(details);
  }
  get("findings").replaceChildren(rows);
  get("result").textContent = findings.length === 0
    ? "รายงานนี้ไม่มีรายการที่ตรวจพบ"
    : matches.length === 0
      ? "ไม่มีรายการตรงกับตัวกรอง"
      : `แสดง ${matches.length} จาก ${findings.length} รายการ`;
}

function loadReport(report) {
  if (!report || typeof report.scan_id !== "string" || !Array.isArray(report.findings) ||
      !report.findings.every((item) => typeof item?.title === "string" && levels.includes(item.severity))) {
    throw new Error("ไฟล์นี้ไม่มีโครงสร้างรายงาน JSON ของ reddog");
  }
  findings = report.findings.map((raw) => {
    const level = raw.severity;
    const location = locationText(raw.location);
    const cves = Array.isArray(raw.cve) ? raw.cve.filter((id) => typeof id === "string") : [];
    const state = raw.status?.kind || "active";
    const searchText = [raw.title, raw.description, raw.scanner, raw.rule_id, location, ...cves]
      .filter((item) => typeof item === "string").join(" ").toLowerCase();
    return { raw, level, location, cves, state, searchText };
  }).sort((a, b) => levels.indexOf(a.level) - levels.indexOf(b.level));

  const totals = Object.fromEntries(levels.map((level) => [level, 0]));
  for (const finding of findings) totals[finding.level]++;
  get("counts").replaceChildren(...levels.map((level) => {
    const item = element("li", "");
    item.append(badge(level, `${level} ${totals[level]}`));
    return item;
  }));
  const targets = Array.isArray(report.targets) ? report.targets : [];
  get("metadata").textContent = [report.scan_id, report.mode, report.finished_at, ...targets]
    .filter((item) => typeof item === "string" && item).join(" · ");
  const runs = Array.isArray(report.runs) ? report.runs.filter((run) => typeof run?.scanner === "string") : [];
  get("runs").replaceChildren(...runs.map((run) => {
    const status = run.status;
    const detail = [status?.reason, status?.error, ...(Array.isArray(status?.errors) ? status.errors : [])];
    return element("li", [run.scanner, status?.state, ...detail].filter(Boolean).join(" · "));
  }));
  get("run-summary").textContent = `สถานะเครื่องมือตรวจ (${runs.length})`;
  filters.forEach((input) => { input.value = ""; });
  get("report").hidden = false;
  renderFindings();
}

for (const level of levels) {
  const option = element("option", level);
  option.value = level;
  get("severity").append(option);
}
filters.forEach((input) => input.addEventListener("input", renderFindings));

get("file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const id = ++loadId;
  const message = get("message");
  message.dataset.error = "false";
  message.textContent = "กำลังอ่านรายงาน…";
  get("report").hidden = true;
  try {
    const raw = await file.text();
    if (id !== loadId) return;
    loadReport(JSON.parse(raw.replace(/^\uFEFF/, "")));
    message.textContent = file.name;
  } catch (error) {
    if (id !== loadId) return;
    message.dataset.error = "true";
    message.textContent = error instanceof SyntaxError ? "ไฟล์นี้ไม่ใช่ JSON ที่อ่านได้" : error.message;
  } finally {
    if (id === loadId) event.target.value = "";
  }
});

async function activateConsole() {
  if (!["http:", "https:"].includes(window.location.protocol) || window.location.hostname !== "127.0.0.1") return;
  let session;
  try {
    const response = await fetch("/api/session");
    if (!response.ok) return;
    session = await response.json();
  } catch {
    return;
  }
  if (typeof session?.path !== "string") return;
  get("source-path").textContent = session.path;
  get("console").hidden = false;
  get("scan").addEventListener("click", scan);
}

async function scan() {
  const button = get("scan");
  const file = get("file");
  const message = get("scan-status");
  const outputs = get("scan-output");
  button.disabled = true;
  file.disabled = true;
  ++loadId;
  file.value = "";
  message.dataset.error = "false";
  message.textContent = "กำลังสแกนซอร์สโค้ด…";
  outputs.replaceChildren();
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "X-Reddog-Console": "1" }
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "สแกนไม่สำเร็จ");
    loadReport(result.report);
    get("message").textContent = "กำลังแสดงผลจากการสแกนล่าสุด";
    get("message").dataset.error = "false";
    message.textContent = `สแกนเสร็จแล้ว พบ ${result.report.findings.length} รายการ`;
    for (const path of result.written) {
      const item = element("li", "");
      item.append(element("code", path));
      outputs.append(item);
    }
    for (const warning of result.warnings) outputs.append(element("li", warning));
  } catch (error) {
    message.dataset.error = "true";
    message.textContent = error.message;
  } finally {
    file.disabled = false;
    button.disabled = false;
  }
}

activateConsole();
