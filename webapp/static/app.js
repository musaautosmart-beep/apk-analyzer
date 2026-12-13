"use strict";

// Security note: every string in a report comes from an untrusted APK.
// It is only ever inserted with textContent, never innerHTML.
// This page talks only to the local scanner on 127.0.0.1: no other network access.

const $ = (sel) => document.querySelector(sel);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RING_LEN = 326.7;
const API_HEADERS = { "X-APKScan": "1" };

const state = { report: null, filter: "all", category: "", query: "", expanded: false, mode: "local" };

const views = {
  upload: $("#upload-view"),
  progress: $("#progress-view"),
  result: $("#result-view"),
  stopped: $("#stopped-view"),
};
const dropzone = $("#dropzone");
const fileInput = $("#file-input");
const errorBox = $("#error");

function show(name) {
  for (const [key, node] of Object.entries(views)) node.hidden = key !== name;
  window.scrollTo({ top: 0 });
}

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text != null) node.textContent = String(text);
  return node;
}

// ------------------------------------------------------------------ config

fetch("/api/config").then((r) => r.json()).then((cfg) => {
  state.mode = cfg.mode;
  $("#version").textContent = "v" + cfg.version;
  $("#btn-stop").hidden = !cfg.can_shutdown;
}).catch(() => {});

// ------------------------------------------------------------------ theme

const THEMES = ["system", "light", "dark"];
const THEME_ICONS = {
  system: "M12 3a9 9 0 1 0 0 18V3z",
  light: "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z",
  dark: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",
};

function currentTheme() {
  const t = document.documentElement.getAttribute("data-theme");
  return t === "light" || t === "dark" ? t : "system";
}

function applyTheme(theme) {
  if (theme === "system") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", theme);
  try { localStorage.setItem("apkscan-theme", theme); } catch (e) { /* ignore */ }
  const btn = $("#btn-theme");
  const label = "Theme: " + theme;
  btn.setAttribute("aria-label", label);
  btn.title = label + " (click to change)";
  $("#theme-icon").setAttribute("d", THEME_ICONS[theme]);
  btn.querySelector(".ring-line").style.display = theme === "system" ? "" : "none";
}

$("#btn-theme").addEventListener("click", () => {
  applyTheme(THEMES[(THEMES.indexOf(currentTheme()) + 1) % THEMES.length]);
});
applyTheme(currentTheme());

// ------------------------------------------------------------------ stop server

$("#btn-stop").addEventListener("click", async () => {
  if (!confirm("Stop the local scanner? You can start it again with the launcher.")) return;
  try {
    await fetch("/api/shutdown", { method: "POST", headers: API_HEADERS });
  } catch (e) { /* server is going away */ }
  $("#btn-stop").hidden = true;
  show("stopped");
});

// ------------------------------------------------------------------ file selection

dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
});
fileInput.addEventListener("change", () => fileInput.files[0] && startScan(fileInput.files[0]));

["dragenter", "dragover"].forEach((t) => dropzone.addEventListener(t, (e) => {
  e.preventDefault(); dropzone.classList.add("drag");
}));
["dragleave", "drop"].forEach((t) => dropzone.addEventListener(t, (e) => {
  e.preventDefault(); dropzone.classList.remove("drag");
}));
// A file dropped anywhere on the selection screen is scanned, not opened.
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => {
  e.preventDefault();
  const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (f && !views.upload.hidden) startScan(f);
});

function showError(msg) {
  show("upload");
  errorBox.textContent = msg;
  errorBox.hidden = false;
}

function formatBytes(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(0) + " KB";
  return n + " B";
}

// ------------------------------------------------------------------ progress

function setProgress(overall, message, scanFraction) {
  const pct = Math.max(0, Math.min(100, Math.round(overall * 100)));
  $("#progress-bar").style.width = pct + "%";
  $("#progress-bar-wrap").setAttribute("aria-valuenow", String(pct));
  $("#progress-pct").textContent = pct + "%";
  if (message) $("#progress-text").textContent = message;

  const stages = [...document.querySelectorAll("#stages li")];
  stages.forEach((li, i) => {
    const at = parseFloat(li.dataset.at);
    const next = i + 1 < stages.length ? parseFloat(stages[i + 1].dataset.at) : 1.01;
    li.classList.remove("active", "done");
    if (scanFraction == null) {
      if (i === 0) li.classList.add("active");
    } else if (scanFraction >= next) {
      li.classList.add("done");
    } else if (scanFraction >= at) {
      li.classList.add("active");
    }
  });
}

function startScan(file) {
  errorBox.hidden = true;
  if (!/\.(apk|aab|xapk|apks|apkm)$/i.test(file.name)) {
    showError("Please choose an Android app file (.apk, .aab, .xapk or .apks).");
    return;
  }
  if (file.size === 0) {
    showError("This file is empty.");
    return;
  }

  $("#progress-title").textContent = "Analyzing " + file.name;
  $("#progress-file").textContent = formatBytes(file.size) + " · processed locally on this device";
  setProgress(0, "Reading file", null);
  show("progress");

  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/scan?name=" + encodeURIComponent(file.name));
  xhr.setRequestHeader("X-APKScan", "1");
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  xhr.responseType = "json";
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) setProgress((e.loaded / e.total) * 0.08, "Reading file", null);
  };
  xhr.onload = () => {
    fileInput.value = "";
    if (xhr.status === 202 && xhr.response && xhr.response.job) {
      poll(xhr.response.job);
    } else {
      const detail = xhr.response && xhr.response.detail;
      showError(typeof detail === "string" ? detail : `Could not start the scan (HTTP ${xhr.status}).`);
    }
  };
  xhr.onerror = () => {
    fileInput.value = "";
    showError("Could not reach the local scanner. Is it still running? Restart it with the launcher.");
  };
  xhr.send(file);
}

async function poll(jobId) {
  let failures = 0;
  for (;;) {
    let job;
    try {
      const r = await fetch("/api/jobs/" + encodeURIComponent(jobId), { cache: "no-store" });
      job = await r.json();
      if (!r.ok) throw new Error(job.detail || "HTTP " + r.status);
      failures = 0;
    } catch (e) {
      if (++failures > 10) {
        showError("Lost connection to the local scanner. Restart it with the launcher.");
        return;
      }
      await new Promise((res) => setTimeout(res, 500));
      continue;
    }
    if (job.state === "done") {
      setProgress(1, "Done", 1);
      showReport(job.report);
      return;
    }
    if (job.state === "error") {
      showError(job.error || "The scan failed.");
      return;
    }
    const f = job.progress || 0;
    setProgress(0.08 + f * 0.92, job.message, f);
    await new Promise((res) => setTimeout(res, 250));
  }
}

// ------------------------------------------------------------------ report

function scoreColor(score) {
  if (score >= 90) return "var(--ok)";
  if (score >= 75) return "var(--low)";
  if (score >= 60) return "var(--medium)";
  if (score >= 40) return "var(--high)";
  return "var(--critical)";
}

function showReport(report) {
  state.report = report;
  state.filter = "all";
  state.category = "";
  state.query = "";
  state.expanded = false;
  $("#search").value = "";
  $("#btn-expand").textContent = "Expand all";

  const app = report.app || {};
  const color = scoreColor(report.score);
  $("#app-title").textContent = app.label || app.package || report.file.name;
  $("#verdict").textContent = report.verdict;
  $("#grade").textContent = "Grade " + report.grade;
  $("#grade").style.setProperty("--grade-color", color);
  $("#score").textContent = report.score;

  const ring = $("#ring-fg");
  ring.style.stroke = color;
  ring.style.strokeDashoffset = RING_LEN;
  requestAnimationFrame(() => requestAnimationFrame(() => {
    ring.style.strokeDashoffset = RING_LEN * (1 - report.score / 100);
  }));

  const total = report.findings.length;
  const sevbar = $("#sevbar");
  const chips = $("#chips");
  sevbar.replaceChildren();
  chips.replaceChildren();
  for (const s of SEVERITIES) {
    const n = report.counts[s] || 0;
    if (n && total) {
      const seg = el("span");
      seg.style.width = (n / total) * 100 + "%";
      seg.style.background = `var(--${s})`;
      sevbar.append(seg);
    }
    chips.append(el("span", { class: `chip sev-${s}${n ? "" : " zero"}` }, `${n} ${s}`));
  }

  const facts = $("#facts");
  facts.replaceChildren();
  const signing = app.signing || {};
  const rows = [
    ["File", report.file.name],
    ["Package", app.package],
    ["Version", [app.version_name, app.version_code != null ? `(${app.version_code})` : ""].join(" ").trim()],
    ["Android SDK", app.min_sdk != null ? `min ${app.min_sdk} · target ${app.target_sdk}` : null],
    ["Framework", (app.frameworks || []).join(", ") || "Native Android (Java/Kotlin)"],
    ["Signature", ((signing.schemes || []).join(", ") || "none") + (signing.debug_certificate ? " (debug key)" : "")],
    ["Size", formatBytes(report.file.size)],
    ["SHA-256", report.file.sha256, true],
  ];
  for (const [k, v, mono] of rows) {
    if (v == null || v === "") continue;
    facts.append(el("dt", {}, k), el("dd", mono ? { class: "mono" } : {}, v));
  }

  const cat = $("#category");
  cat.replaceChildren(el("option", { value: "" }, "All categories"));
  [...new Set(report.findings.map((f) => f.category))].sort().forEach((c) => cat.append(el("option", { value: c }, c)));

  renderFilters();
  renderFindings();

  const notes = $("#notes");
  notes.replaceChildren();
  for (const n of report.notes || []) notes.append(el("p", {}, "Note: " + n));
  const st = report.stats || {};
  notes.append(el("p", {}, `Scanned ${st.files} files and ${Number(st.strings_scanned || 0).toLocaleString()} strings in ${st.seconds}s, entirely on this device.`));
  $("#disclaimer").textContent = report.disclaimer;

  show("result");
}

function renderFilters() {
  const box = $("#filters");
  box.replaceChildren();
  const r = state.report;
  const options = [["all", `All ${r.findings.length}`]].concat(
    SEVERITIES.filter((s) => r.counts[s]).map((s) => [s, `${s[0].toUpperCase() + s.slice(1)} ${r.counts[s]}`])
  );
  for (const [key, label] of options) {
    const b = el("button", { type: "button", "aria-pressed": String(state.filter === key) }, label);
    b.addEventListener("click", () => { state.filter = key; renderFilters(); renderFindings(); });
    box.append(b);
  }
}

function renderFindings() {
  const box = $("#findings");
  const tpl = $("#tpl-finding");
  box.replaceChildren();
  const q = state.query.trim().toLowerCase();
  let shown = 0;

  for (const f of state.report.findings) {
    if (state.filter !== "all" && f.severity !== state.filter) continue;
    if (state.category && f.category !== state.category) continue;
    if (q) {
      const hay = [f.title, f.category, f.description, f.recommendation, ...f.evidence.map((e) => e.location + " " + e.value)].join(" ").toLowerCase();
      if (!hay.includes(q)) continue;
    }
    const node = tpl.content.firstElementChild.cloneNode(true);
    node.classList.add("sev-" + f.severity);
    node.querySelector(".sev").textContent = f.severity;
    node.querySelector(".f-title").textContent = f.title;
    node.querySelector(".f-cat").textContent = f.category;
    const count = node.querySelector(".f-count");
    if (f.evidence.length > 1) count.textContent = f.evidence.length; else count.remove();
    node.querySelector(".f-desc").textContent = f.description;

    const tbody = node.querySelector("tbody");
    if (f.evidence.length) {
      for (const ev of f.evidence) {
        const tr = el("tr");
        tr.append(el("td", {}, ev.location), el("td", {}, ev.value || "–"));
        tbody.append(tr);
      }
    } else {
      node.querySelector(".table-wrap").remove();
    }
    const fix = node.querySelector(".fix");
    if (f.recommendation) fix.querySelector("p").textContent = f.recommendation; else fix.remove();

    node.open = state.expanded || f.severity === "critical" || f.severity === "high";
    box.append(node);
    shown++;
  }
  const none = state.report.findings.length === 0;
  $("#empty").hidden = shown > 0 || none;
  if (none) box.append(el("p", { class: "empty" }, "No issues found by the automated checks."));
}

$("#search").addEventListener("input", (e) => { state.query = e.target.value; renderFindings(); });
$("#category").addEventListener("change", (e) => { state.category = e.target.value; renderFindings(); });
$("#btn-expand").addEventListener("click", () => {
  state.expanded = !state.expanded;
  $("#btn-expand").textContent = state.expanded ? "Collapse all" : "Expand all";
  document.querySelectorAll(".finding").forEach((d) => (d.open = state.expanded));
});

$("#btn-new").addEventListener("click", () => {
  errorBox.hidden = true;
  state.report = null;
  show("upload");
});

// ------------------------------------------------------------------ export

const isDesktop = () => !!(window.pywebview && window.pywebview.api && window.pywebview.api.save_file);
window.addEventListener("pywebviewready", () => { $("#btn-print").hidden = true; });

async function saveFile(name, content, mime) {
  if (isDesktop()) {
    await window.pywebview.api.save_file(name, content);
    return;
  }
  const blob = new Blob([content], { type: mime });
  const a = el("a", { href: URL.createObjectURL(blob), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function baseName() {
  return (state.report.file.name || "app").replace(/\.[^.]+$/, "");
}

$("#btn-print").addEventListener("click", () => {
  document.querySelectorAll(".finding").forEach((d) => (d.open = true));
  window.print();
});

$("#btn-json").addEventListener("click", () => {
  saveFile(baseName() + ".security.json", JSON.stringify(state.report, null, 2), "application/json");
});

// Standalone HTML report: the rendered results (inserted via textContent, so the
// serialisation is escaped) plus the stylesheet. Contains no scripts.
$("#btn-html").addEventListener("click", async () => {
  const css = await fetch("/static/app.css").then((r) => r.text()).catch(() => "");
  const view = views.result.cloneNode(true);
  view.querySelectorAll(".no-print").forEach((n) => n.remove());
  view.querySelectorAll("details").forEach((d) => d.setAttribute("open", ""));
  view.removeAttribute("hidden");
  const foot = el("p", { class: "disclaimer" },
    `Generated ${new Date().toLocaleString()} by APK Security Scanner ${state.report.tool.version} (offline). SHA-256 of scanned file: ${state.report.file.sha256}`);
  const title = el("title", {}, "Security report: " + state.report.file.name);
  const theme = currentTheme() === "system" ? "" : ` data-theme="${currentTheme()}"`;
  const html = `<!DOCTYPE html>\n<html lang="en"${theme}><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` + title.outerHTML +
    "<style>" + css.replace(/<\//g, "<\\/") + "\n#result-view{padding-top:32px}#findings{margin-top:20px}</style>" +
    `</head><body><main class="wrap">` + view.outerHTML + foot.outerHTML + "</main></body></html>";
  saveFile(baseName() + ".security.html", html, "text/html");
});
