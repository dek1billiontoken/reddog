"use strict";

const levels = ["critical", "high", "medium", "low", "info"];
const priorities = ["now", "soon", "track"];
const get = (id) => document.getElementById(id);
const filters = ["search", "severity", "status", "priority"].map(get);
let findings = [];
let loadId = 0;
const latestReports = new Map();
const number = new Intl.NumberFormat("th-TH");

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function badge(level, text = level) {
  const known = levels.includes(level) || priorities.includes(level);
  return element("span", text, `badge ${known ? level : ""}`);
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
  const [search, severity, status, priority] = filters.map((input) => input.value);
  const terms = search.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches = findings.filter((finding) =>
    (!severity || finding.level === severity) &&
    (!status || finding.state === status) &&
    (!priority || finding.priority === priority) &&
    terms.every((term) => finding.searchText.includes(term)));
  const rows = document.createDocumentFragment();
  for (const item of matches) {
    const { raw, level, state, location, priority: order } = item;
    const details = element("details", "");
    const summary = element("summary", "");
    summary.append(badge(level));
    if (order) summary.append(badge(order, order));
    summary.append(document.createTextNode(raw.title));
    details.append(summary);
    const identifiers = [raw.scanner, raw.rule_id, location, state, ...item.cves];
    if (raw.exploit?.kev === true) identifiers.push("CISA KEV");
    details.append(element("p", identifiers.filter(Boolean).join(" · "), "muted"));
    const reasons = Array.isArray(raw.triage?.reasons) ? raw.triage.reasons : [];
    if (reasons.length > 0) details.append(element("p", `เหตุผล: ${reasons.join(", ")}`, "muted"));
    if (raw.duplicate_of) details.append(element("p", `ซ้ำกับรายการอื่น (fp ${raw.duplicate_of})`, "muted"));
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

function validateReport(report) {
  if (!report || typeof report.scan_id !== "string" || !Array.isArray(report.findings) ||
      !report.findings.every((item) => typeof item?.title === "string" && levels.includes(item.severity))) {
    throw new Error("ไฟล์นี้ไม่มีโครงสร้างรายงาน JSON ของ reddog");
  }
}

function loadReport(report) {
  findings = report.findings.map((raw) => {
    const level = raw.severity;
    const location = locationText(raw.location);
    const cves = Array.isArray(raw.cve) ? raw.cve.filter((id) => typeof id === "string") : [];
    const state = raw.status?.kind || "active";
    const priority = typeof raw.triage?.priority === "string" ? raw.triage.priority : "";
    const searchText = [raw.title, raw.description, raw.scanner, raw.rule_id, location, ...cves]
      .filter((item) => typeof item === "string").join(" ").toLowerCase();
    return { raw, level, location, cves, state, priority, searchText };
  }).sort((a, b) => levels.indexOf(a.level) - levels.indexOf(b.level) ||
    priorities.indexOf(a.priority) - priorities.indexOf(b.priority));

  const totals = Object.fromEntries(levels.map((level) => [level, 0]));
  for (const finding of findings) totals[finding.level]++;
  const extra = [];
  const now = findings.filter((finding) => finding.priority === "now").length;
  const soon = findings.filter((finding) => finding.priority === "soon").length;
  const duplicates = findings.filter((finding) => finding.raw.duplicate_of).length;
  if (now > 0) extra.push(badge("now", `now ${now}`));
  if (soon > 0) extra.push(badge("soon", `soon ${soon}`));
  if (duplicates > 0) extra.push(badge("track", `ซ้ำ ${duplicates}`));
  get("counts").replaceChildren(...levels.map((level) => {
    const item = element("li", "");
    item.append(badge(level, `${level} ${totals[level]}`));
    return item;
  }), ...extra);
  const targets = Array.isArray(report.targets) ? report.targets : [];
  get("metadata").textContent = [report.tool, report.scan_id, report.mode, report.finished_at, ...targets]
    .filter((item) => typeof item === "string" && item).join(" · ");
  const note = get("report-note");
  note.textContent = typeof report.data_note === "string" ? report.data_note : "";
  note.hidden = !note.textContent;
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

function reportTargets(report) {
  return Array.isArray(report.targets)
    ? [...new Set(report.targets.filter((target) => typeof target === "string" && target))].sort()
    : [];
}

function reportScope(report, label, fileName) {
  const targets = reportTargets(report);
  const mode = report.mode || "unknown";
  const hasUnqualifiedPath = (mode === "code" || mode === "all") && targets.some((target) =>
    !/^(?:[a-z]:[\\/]|[\\/]|image:|image-archive:|ssh:|local-network$)/i.test(target));
  const name = label || (hasUnqualifiedPath ? fileName : targets.join(" · ")) || fileName;
  const identity = label || (targets.length && !hasUnqualifiedPath ? targets : report.scan_id);
  return { name, mode, key: JSON.stringify([identity, mode]) };
}

function rememberReport(report, label, fileName) {
  validateReport(report);
  const scope = reportScope(report, label, fileName);
  const time = Date.parse(report.finished_at || report.started_at) || 0;
  const current = latestReports.get(scope.key);
  if (current && current.time > time) return current;
  const entry = { ...scope, report, time };
  latestReports.set(scope.key, entry);
  return entry;
}

function coverage(report) {
  const states = Array.isArray(report.runs) ? report.runs.map((run) => run?.status?.state) : [];
  if (states.length && states.every((state) => state === "imported")) return "นำเข้ารายงานภายนอก";
  if (!states.length || states.every((state) => state === "skipped")) return "ไม่มีผลการตรวจ";
  if (states.every((state) => state === "failed" || state === "skipped")) return "ตรวจไม่สำเร็จ";
  return states.every((state) => state === "completed") ? "ตรวจสำเร็จ" : "ตรวจบางส่วน";
}

function listItem(text) {
  return element("li", text);
}

function showEntry(entry, search = "") {
  loadReport(entry.report);
  get("report-heading").textContent = `รายละเอียดรายงาน · ${entry.name}`;
  get("search").value = search;
  renderFindings();
  get("report-heading").focus();
}

function entryButton(text, entry, search = "") {
  const button = element("button", text, "text-button");
  button.type = "button";
  button.addEventListener("click", () => showEntry(entry, search));
  return button;
}

function renderPortfolio() {
  const entries = [...latestReports.values()];
  get("portfolio").hidden = entries.length === 0;
  if (!entries.length) return;

  const counts = Object.fromEntries(levels.map((level) => [level, 0]));
  const packages = new Map();
  const licenses = new Map();
  let urgentScopes = 0;
  let incomplete = 0;
  const failedGates = [];
  const summaries = entries.map((entry) => {
    const state = coverage(entry.report);
    if (state !== "ตรวจสำเร็จ" && state !== "นำเข้ารายงานภายนอก") incomplete++;
    if (entry.report.gate?.failed === true) failedGates.push(entry);
    const active = entry.report.findings.filter((finding) => !finding.status);
    // Duplicates are the same issue seen by another scanner; counting them
    // would inflate every portfolio number.
    const unique = active.filter((finding) => !finding.duplicate_of);
    const severity = levels.find((level) => unique.some((finding) => finding.severity === level));
    if (severity === "critical" || severity === "high") urgentScopes++;

    for (const finding of unique) {
      counts[finding.severity]++;
      if (finding.category === "license") {
        const key = finding.rule_id || finding.title;
        const item = licenses.get(key) || { title: finding.title, key, entries: new Set() };
        item.entries.add(entry);
        licenses.set(key, item);
      }
      const { type, name, version } = finding.location || {};
      if (finding.category !== "vulnerability" || type !== "package" ||
          typeof name !== "string" || typeof version !== "string" || !name || !version) continue;
      const key = JSON.stringify([name, version]);
      const item = packages.get(key) || { name, version, entries: new Set(), severity: finding.severity };
      item.entries.add(entry);
      if (levels.indexOf(finding.severity) < levels.indexOf(item.severity)) item.severity = finding.severity;
      packages.set(key, item);
    }
    return { entry, severity, state, total: unique.length };
  });

  get("portfolio-metrics").replaceChildren(...[
    [entries.length, "ขอบเขตที่นำเข้า"],
    [urgentScopes, "ขอบเขตที่มี Critical หรือ High"],
    [incomplete, "ขอบเขตที่ตรวจไม่ครบ"],
    [failedGates.length, "ขอบเขตที่ไม่ผ่าน CI gate"],
    [packages.size, "แพ็กเกจและเวอร์ชันที่พบช่องโหว่"],
  ].map(([value, label]) => {
    const item = listItem("");
    item.append(element("strong", number.format(value)), label);
    return item;
  }));

  const max = Math.max(1, ...Object.values(counts));
  get("portfolio-risk").replaceChildren(...levels.map((level) => {
    const item = listItem("");
    const bar = element("progress", "");
    bar.max = max;
    bar.value = counts[level];
    bar.setAttribute("aria-label", `${level} ${counts[level]} รายการ`);
    item.append(badge(level), bar, element("span", number.format(counts[level])));
    return item;
  }));

  summaries.sort((a, b) => (a.severity ? levels.indexOf(a.severity) : levels.length) -
    (b.severity ? levels.indexOf(b.severity) : levels.length) || b.entry.time - a.entry.time);
  get("portfolio-projects").replaceChildren(...summaries.map(({ entry, severity, state, total }) => {
    const row = listItem("");
    const date = entry.time ? new Date(entry.time).toLocaleString("th-TH") : "ไม่ทราบเวลาสแกน";
    row.append(entryButton(entry.name, entry),
      element("p", `${entry.mode} · ${state} · ${number.format(total)} รายการที่ยังเปิด · ${date}`, "muted"));
    if (severity) row.append(badge(severity));
    return row;
  }));

  const packageRows = [...packages.values()]
    .sort((a, b) => b.entries.size - a.entries.size || levels.indexOf(a.severity) - levels.indexOf(b.severity))
    .slice(0, 10).map((item) => {
      const row = listItem("");
      row.append(element("strong", `${item.name} @ ${item.version}`),
        element("p", `${number.format(item.entries.size)} ขอบเขต · ${item.severity}`, "muted"));
      for (const entry of item.entries) {
        const line = element("div", "");
        line.append(entryButton(entry.name, entry, `${item.name}@${item.version}`));
        row.append(line);
      }
      return row;
    });
  get("portfolio-packages").replaceChildren(...(packageRows.length ? packageRows : [listItem("ไม่มีรายการช่องโหว่ที่ระบุชื่อและเวอร์ชันแพ็กเกจ")]));

  const licenseRows = [...licenses.values()].sort((a, b) => b.entries.size - a.entries.size)
    .slice(0, 10).map((item) => {
      const row = listItem("");
      row.append(element("strong", item.title), element("p", `${item.entries.size} ขอบเขต`, "muted"));
      for (const entry of item.entries) {
        const line = element("div", "");
        line.append(entryButton(entry.name, entry, item.key));
        row.append(line);
      }
      return row;
    });
  const gateRows = failedGates.map((entry) => {
    const row = listItem("");
    const { fail_on: minimum, fail_on_kev: kev } = entry.report.gate;
    const rules = [minimum ? `ตั้งเกณฑ์ไว้ที่ ${minimum}` : "", kev ? "ใช้เกณฑ์ CISA KEV" : ""].filter(Boolean);
    row.append(entryButton(entry.name, entry), element("p", ["ไม่ผ่าน CI gate", ...rules].join(" · "), "muted"));
    return row;
  });
  const policyRows = [...gateRows, ...licenseRows];
  const hasGate = entries.some(({ report }) => report.gate?.fail_on || report.gate?.fail_on_kev);
  get("portfolio-policy").replaceChildren(...(policyRows.length ? policyRows : [
    listItem(hasGate ? "ไม่มี CI gate ที่ไม่ผ่านหรือรายการไลเซนส์ที่ยังเปิด" : "รายงานชุดนี้ไม่มีเกณฑ์ CI gate และไม่มีรายการไลเซนส์ที่ยังเปิด"),
  ]));
}

for (const level of levels) {
  const option = element("option", level);
  option.value = level;
  get("severity").append(option);
}
filters.forEach((input) => input.addEventListener("input", renderFindings));

get("file").addEventListener("change", async (event) => {
  const files = [...event.target.files];
  if (!files.length) return;
  const id = ++loadId;
  const label = get("project-label").value.trim();
  const message = get("message");
  message.dataset.error = "false";
  message.textContent = "กำลังอ่านรายงาน…";
  const errors = [];
  let loaded = 0;
  let last;
  for (const file of files) {
    try {
      const raw = await file.text();
      if (id !== loadId) return;
      last = rememberReport(JSON.parse(raw.replace(/^\uFEFF/, "")), label, file.name);
      loaded++;
    } catch (error) {
      errors.push(`${file.name} · ${error instanceof SyntaxError ? "ไฟล์นี้ไม่ใช่ JSON ที่อ่านได้" : error.message}`);
    }
    if (id !== loadId) return;
  }
  renderPortfolio();
  if (last) {
    loadReport(last.report);
    get("report-heading").textContent = `รายละเอียดรายงาน · ${last.name}`;
  }
  message.dataset.error = String(errors.length > 0);
  message.textContent = [`อ่านสำเร็จ ${loaded} จาก ${files.length} ไฟล์`, ...errors].join(" · ");
  event.target.value = "";
});

get("clear-portfolio").addEventListener("click", () => {
  ++loadId;
  latestReports.clear();
  findings = [];
  get("report").hidden = true;
  get("file").value = "";
  get("message").dataset.error = "false";
  get("message").textContent = "ล้างรายงานแล้ว";
  renderPortfolio();
  get("file").focus();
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
    const entry = rememberReport(result.report, get("source-path").textContent, "ผลสแกนล่าสุด");
    renderPortfolio();
    loadReport(entry.report);
    get("report-heading").textContent = `รายละเอียดรายงาน · ${entry.name}`;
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
