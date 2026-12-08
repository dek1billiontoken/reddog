"use strict";

const levels = ["critical", "high", "medium", "low", "info"];
const priorities = ["now", "soon", "track"];
const get = (id) => document.getElementById(id);
const filters = ["search", "severity", "status", "priority"].map(get);
let findings = [];
let currentReport = null;
let loadId = 0;
let exampleEntry = null;
const quietRisks = ["notice", "unencumbered"];
const riskOrder = ["forbidden", "restricted", "reciprocal", "unknown", "notice", "unencumbered"];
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

const text = (value) => typeof value === "string" ? value : "";
const strings = (value) => Array.isArray(value) ? value.filter((item) => typeof item === "string") : [];

// Report data is untrusted: keep only well-formed entries.
function upgradesOf(report) {
  if (!Array.isArray(report?.upgrades)) return [];
  return report.upgrades.filter((u) => typeof u?.package === "string" && typeof u?.current === "string")
    .map((u) => ({
      package: u.package,
      current: u.current,
      recommended: text(u.recommended),
      resolves: strings(u.resolves),
      unresolved: strings(u.unresolved),
      severity: levels.includes(u.max_severity) ? u.max_severity : "info",
      kev: u.kev === true,
      source: text(u.source),
      verified: typeof u.verified === "boolean" ? u.verified : null,
      remaining: strings(u.recommended_advisories),
    }));
}

function obligationsOf(report) {
  const raw = report?.license_obligations;
  if (!raw || !Array.isArray(raw.components)) return [];
  return raw.components.filter((c) => typeof c?.component === "string")
    .map((c) => ({
      component: c.component,
      version: text(c.version),
      license: text(c.license),
      risk: riskOrder.includes(c.risk) ? c.risk : "unknown",
      obligations: strings(c.obligations),
    }))
    .sort((a, b) => riskOrder.indexOf(a.risk) - riskOrder.indexOf(b.risk) || a.component.localeCompare(b.component));
}

function cell(content) {
  const td = element("td", "");
  if (content instanceof Node) td.append(content);
  else td.textContent = content;
  return td;
}

function renderUpgrades(report) {
  const items = upgradesOf(report);
  get("upgrades-panel").hidden = items.length === 0;
  get("upgrades").replaceChildren(...items.map((u) => {
    const row = element("tr", "");
    const severity = element("span", "");
    severity.append(badge(u.severity));
    if (u.kev) severity.append(document.createTextNode(" CISA KEV"));
    const current = cell(u.current);
    current.className = "nowrap";
    const target = cell(element("strong", u.recommended || "ยังไม่มีเวอร์ชันที่แก้"));
    if (u.recommended) target.className = "nowrap";
    if (u.verified === true) target.append(element("div", "ตรวจแล้ว ไม่พบ advisory", "muted"));
    if (u.verified === false) target.append(element("div", `ยังโดน: ${u.remaining.join(", ")}`, "muted"));
    row.append(cell(u.package), current, target,
      cell(u.resolves.join(", ")), cell(u.unresolved.join(", ")), cell(severity), cell(u.source));
    return row;
  }));
}

function renderObligations() {
  const items = obligationsOf(currentReport);
  get("obligations-panel").hidden = items.length === 0;
  if (!items.length) return;
  const counts = new Map();
  for (const item of items) counts.set(item.risk, (counts.get(item.risk) || 0) + 1);
  get("obligations-summary").textContent = `${number.format(items.length)} component · ` +
    riskOrder.filter((risk) => counts.has(risk)).map((risk) => `${risk} ${number.format(counts.get(risk))}`).join(" · ");
  const showAll = get("obligations-all").checked;
  const shown = items.filter((item) => showAll || !quietRisks.includes(item.risk));
  get("obligations").replaceChildren(...(shown.length ? shown.map((item) => {
    const row = element("tr", "");
    const list = element("ul", "");
    list.append(...item.obligations.map((o) => element("li", o)));
    const version = cell(item.version);
    version.className = "nowrap";
    row.append(cell(item.component), version, cell(item.license || "ไม่ระบุ"),
      cell(badge(item.risk)), cell(list));
    return row;
  }) : [(() => {
    const row = element("tr", "");
    const td = cell("ทุก component เป็น notice หรือ unencumbered: เก็บ copyright และตัวบทไลเซนส์ไว้กับซอฟต์แวร์ที่แจกจ่าย");
    td.colSpan = 5;
    row.append(td);
    return row;
  })()]));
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
    const reach = raw.reachability;
    if (reach && typeof reach.status === "string") {
      const label = { referenced: "เรียกใช้ฟังก์ชันที่มีช่องโหว่", imported: "import แต่ไม่พบการเรียกฟังก์ชันที่มีช่องโหว่", not_imported: "dependency ตรงที่โค้ดไม่ได้ import" }[reach.status] ?? reach.status;
      const evidence = Array.isArray(reach.evidence) && reach.evidence.length > 0 ? ` (${reach.evidence.join(", ")})` : "";
      details.append(element("p", `Reachability: ${label}${evidence}`, "muted"));
    }
    const ai = raw.ai_review;
    if (ai && typeof ai.verdict === "string") {
      const verdict = { true_positive: "น่าจะเป็นช่องโหว่จริง", false_positive: "น่าจะเป็น false positive", uncertain: "ตัดสินไม่ได้จากโค้ดที่เห็น" }[ai.verdict] ?? ai.verdict;
      const confidence = { high: "มั่นใจสูง", medium: "มั่นใจปานกลาง", low: "มั่นใจต่ำ" }[ai.confidence] ?? String(ai.confidence ?? "");
      details.append(element("p", `AI review: ${verdict} (${confidence}) — ${String(ai.rationale ?? "")} [${String(ai.model ?? "")}]`, "muted"));
      for (const op of Array.isArray(ai.opinions) ? ai.opinions : []) {
        details.append(element("p", `  · ${String(op.model ?? "")}: ${String(op.verdict ?? "")} / ${String(op.confidence ?? "")} — ${String(op.rationale ?? "")}`, "muted"));
      }
    }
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
  currentReport = report;
  renderUpgrades(report);
  get("obligations-all").checked = false;
  renderObligations();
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
  const example = get("example");
  if (example) example.hidden = entries.length > 0;
  if (!entries.length) return;

  const counts = Object.fromEntries(levels.map((level) => [level, 0]));
  const packages = new Map();
  const licenses = new Map();
  const upgrades = new Map();
  const obligationRisks = new Map();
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
    for (const u of upgradesOf(entry.report)) {
      const key = JSON.stringify([u.package, u.current]);
      const item = upgrades.get(key) || { ...u, entries: new Set() };
      item.entries.add(entry);
      item.kev = item.kev || u.kev;
      if (levels.indexOf(u.severity) < levels.indexOf(item.severity)) item.severity = u.severity;
      upgrades.set(key, item);
    }
    for (const c of obligationsOf(entry.report)) {
      if (quietRisks.includes(c.risk)) continue;
      const key = JSON.stringify([c.component, c.version]);
      const item = obligationRisks.get(key) || { ...c, entries: new Set() };
      item.entries.add(entry);
      obligationRisks.set(key, item);
    }
    return { entry, severity, state, total: unique.length };
  });

  get("portfolio-metrics").replaceChildren(...[
    [entries.length, "ขอบเขตที่นำเข้า"],
    [urgentScopes, "ขอบเขตที่มี Critical หรือ High"],
    [incomplete, "ขอบเขตที่ตรวจไม่ครบ"],
    [failedGates.length, "ขอบเขตที่ไม่ผ่าน CI gate"],
    [packages.size, "แพ็กเกจและเวอร์ชันที่พบช่องโหว่"],
    [upgrades.size, "component ที่ควรอัปเกรด"],
    [[...upgrades.values()].filter((u) => u.kev).length, "component ที่มีช่องโหว่ใน CISA KEV"],
    [obligationRisks.size, "component ที่มีข้อผูกพันไลเซนส์ต้องตรวจ"],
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

  const upgradeRows = [...upgrades.values()]
    .sort((a, b) => Number(b.kev) - Number(a.kev) || levels.indexOf(a.severity) - levels.indexOf(b.severity) ||
      b.entries.size - a.entries.size)
    .slice(0, 10).map((u) => {
      const row = listItem("");
      const target = u.recommended ? `${u.current} → ${u.recommended}` : `${u.current} (ยังไม่มีเวอร์ชันที่แก้)`;
      row.append(element("strong", `${u.package} ${target}`));
      const facts = [`${number.format(u.entries.size)} ขอบเขต`, u.severity, `แก้ได้ ${u.resolves.length}`];
      if (u.unresolved.length) facts.push(`ยังไม่มี fix ${u.unresolved.length}`);
      if (u.kev) facts.push("CISA KEV");
      row.append(element("p", facts.join(" · "), "muted"));
      for (const entry of u.entries) {
        const line = element("div", "");
        line.append(entryButton(entry.name, entry, `${u.package}@${u.current}`));
        row.append(line);
      }
      return row;
    });
  get("portfolio-upgrades").replaceChildren(...(upgradeRows.length ? upgradeRows : [listItem("ไม่มี component ที่ต้องอัปเกรดจากรายงานชุดนี้")]));

  const obligationRows = [...obligationRisks.values()]
    .sort((a, b) => riskOrder.indexOf(a.risk) - riskOrder.indexOf(b.risk) || b.entries.size - a.entries.size)
    .slice(0, 10).map((c) => {
      const row = listItem("");
      const head = element("strong", `${c.component} @ ${c.version} `);
      head.append(badge(c.risk));
      row.append(head, element("p", `${c.license || "ไม่ระบุไลเซนส์"} · ${number.format(c.entries.size)} ขอบเขต`, "muted"));
      for (const entry of c.entries) {
        const line = element("div", "");
        line.append(entryButton(entry.name, entry));
        row.append(line);
      }
      return row;
    });
  const hasObligations = entries.some(({ report }) => obligationsOf(report).length > 0);
  get("portfolio-obligations").replaceChildren(...(obligationRows.length ? obligationRows : [listItem(hasObligations
    ? "ทุก component เป็น notice หรือ unencumbered"
    : "รายงานชุดนี้ไม่มีข้อมูลข้อผูกพันไลเซนส์ (ต้องใช้รายงานจาก reddog รุ่นที่มี license_obligations)")]));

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

if (get("severity").options.length === 1) {
  for (const level of levels) {
    const option = element("option", level);
    option.value = level;
    get("severity").append(option);
  }
}
filters.forEach((input) => input.addEventListener("input", renderFindings));
get("obligations-all").addEventListener("change", renderObligations);

get("example")?.addEventListener("click", () => {
  const report = JSON.parse(get("example-report").content.textContent);
  exampleEntry = rememberReport(report, "รายงานตัวอย่าง", "example.json");
  renderPortfolio();
  loadReport(report);
  get("report-heading").textContent = "รายละเอียดรายงาน · รายงานตัวอย่าง";
  get("message").dataset.error = "false";
  get("message").textContent = "กำลังแสดงข้อมูลสมมติจากรายงานตัวอย่าง";
  get("portfolio-heading").focus();
});

function removeExample() {
  if (exampleEntry && latestReports.get(exampleEntry.key) === exampleEntry) {
    latestReports.delete(exampleEntry.key);
  }
  exampleEntry = null;
}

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
      removeExample();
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
  exampleEntry = null;
  findings = [];
  currentReport = null;
  get("report").hidden = true;
  get("file").value = "";
  get("message").dataset.error = "false";
  get("message").textContent = "ล้างรายงานแล้ว";
  renderPortfolio();
  get("file").focus();
});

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
    removeExample();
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

get("scan")?.addEventListener("click", scan);
