
"use strict";

/* ------------------------------------------------------------------
   CONFIGURATION
------------------------------------------------------------------- */
const API_BASE_URL = "https://ai-cyber-defence-2.onrender.com";
const UPLOAD_FIELD = "file";

const TEXTURE_URL = "https://cdn.jsdelivr.net/npm/three-globe@2.31.0/example/img/";
const CLASSES = [
  { key: "BENIGN", id: "benign", css: "c-benign", color: "#2ef2a0", meaning: "Looks like normal network traffic." },
  { key: "FTP-Patator", id: "ftp", css: "c-ftp", color: "#ff9a3d", meaning: "Looks like repeated password guessing against a file transfer (FTP) login." },
  { key: "SSH-Patator", id: "ssh", css: "c-ssh", color: "#ff4d6d", meaning: "Looks like repeated password guessing against a remote access (SSH) login." }
];

const $ = (id) => document.getElementById(id);
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const state = { view: "dashboard", online: null, history: [], file: null, busy: false };

/* ------------------------------------------------------------------
   HELPERS
------------------------------------------------------------------- */
const formatNumber = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString("en-US"));
const formatShare = (n, total) => (total ? `${((n / total) * 100).toFixed(n && n / total < 0.01 ? 2 : 1)}%` : "0%");

function element(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined) node.textContent = options.text;
  if (options.title) node.title = options.title;
  node.append(...children);
  return node;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

/* Parse SQLite timestamps as UTC and display them in IST. */
function parseTimestamp(value) {
  if (!value) return null;

  let timestamp = String(value).trim();

  if (!timestamp.includes("T")) {
    timestamp = timestamp.replace(" ", "T");
  }

  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(timestamp);

  const date = new Date(
    hasTimezone ? timestamp : `${timestamp}Z`
  );

  return Number.isNaN(date.getTime()) ? null : date;
}

function formatIST(date, options) {
  if (!date) return "No timestamp";

  return new Intl.DateTimeFormat("en-IN", {
    ...options,
    timeZone: "Asia/Kolkata"
  }).format(date);
}

function animateNumber(node, value) {
  if (value === null || value === undefined) { node.textContent = "—"; return; }
  const from = Number(node.dataset.value || 0);
  node.dataset.value = value;
  if (reducedMotion || from === value) { node.textContent = formatNumber(value); return; }
  const start = performance.now();
  const step = (now) => {
    if (Number(node.dataset.value) !== value) return;
    const progress = Math.min(1, (now - start) / 1300);
    const eased = 1 - Math.pow(1 - progress, 4);
    node.textContent = formatNumber(Math.round(from + (value - from) * eased));
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function seededRandom(seed) {
  let value = seed;
  return () => {
    value = (value * 16807) % 2147483647;
    return value / 2147483647;
  };
}

/* ------------------------------------------------------------------
   API
------------------------------------------------------------------- */
async function request(path, options = {}, timeout = 0) {
  const controller = new AbortController();
  const timer = timeout ? setTimeout(() => controller.abort(), timeout) : null;
  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, { ...options, signal: controller.signal });
  } catch (cause) {
    throw new Error(`Can't reach ${API_BASE_URL}. Start your FastAPI server and make sure CORS allows this page.`, { cause });
  } finally {
    clearTimeout(timer);
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body && body.detail;
    const message = Array.isArray(detail)
      ? detail.map((item) => `${(item.loc || []).join(" › ")}: ${item.msg}`).join("; ")
      : typeof detail === "string" ? detail : `The backend answered with status ${response.status}.`;
    throw new Error(message);
  }
  if (body === null) throw new Error("The backend's answer was not valid JSON.");
  return body;
}

/* ------------------------------------------------------------------
   HISTORY DATA NORMALISATION
------------------------------------------------------------------- */
const simplify = (text) => String(text).toLowerCase().replace(/[^a-z0-9]/g, "");

function firstValue(record, keys) {
  const key = keys.find((name) => record[name] !== undefined && record[name] !== null);
  return key ? record[key] : null;
}

function readCounts(record) {
  let source = firstValue(record, ["class_distribution", "distribution", "classification_summary", "summary"]);
  if (typeof source === "string") {
    try { source = JSON.parse(source); } catch { source = null; }
  }
  const pairs = new Map();
  if (Array.isArray(source)) {
    source.forEach((item) => pairs.set(simplify(firstValue(item, ["class", "label", "name"])), firstValue(item, ["count", "value", "records"])));
  } else {
    Object.entries(source || record).forEach(([key, value]) => {
      const count = value && typeof value === "object" ? value.count : value;
      pairs.set(simplify(key).replace(/count$/, ""), count);
    });
  }
  const known = CLASSES.some((item) => pairs.has(simplify(item.key)));
  if (!known) return null;
  return CLASSES.map((item) => Number(pairs.get(simplify(item.key))) || 0);
}

function normalise(record) {
  const counts = readCounts(record);
  const records = firstValue(record, ["records_analysed", "records_analyzed", "total_records", "record_count", "records"]);
  const stamp = firstValue(record, ["timestamp", "created_at", "analysed_at", "analyzed_at", "uploaded_at", "date"]);
  const date = parseTimestamp(stamp);

  return {
    id: firstValue(record, ["analysis_id", "id"]),
    filename: firstValue(record, ["filename", "file_name", "file"]) || "Unnamed file",
    records: records !== null ? Number(records) : counts ? counts.reduce((a, b) => a + b, 0) : null,
    counts,
    date
  };
}

function normaliseHistory(body) {
  const list = Array.isArray(body) ? body : firstValue(body, ["history", "analyses", "records", "items", "results", "data"]);
  if (!Array.isArray(list)) throw new Error("The backend's history answer did not contain a list of analyses.");
  const entries = list.map(normalise);
  return entries.every((entry) => entry.date) ? entries.sort((a, b) => b.date - a.date) : entries;
}

/* ------------------------------------------------------------------
   CONNECTION STATUS
------------------------------------------------------------------- */
function setConnection(name, status, text) {
  $(`conn-${name}`).dataset.state = status;
  $(`conn-${name}-text`).textContent = text;
}

function readHealthField(health, pattern) {
  const key = Object.keys(health || {}).find((name) => pattern.test(name));
  if (!key) return null;
  const value = health[key];
  if (value && typeof value === "object") return null;
  const good = typeof value === "boolean" ? value : !/dis|not|err|fail|off|down|false|unavail|missing/i.test(String(value));
  return { good, text: typeof value === "boolean" ? null : String(value) };
}

async function refreshData() {
  $("system-status").dataset.state = "checking";
  $("system-status-text").textContent = "Connecting";
  ["backend", "database", "model"].forEach((name) => setConnection(name, "checking", "Checking"));
  showHistoryState("loading");
  $("history-refresh").classList.add("is-busy");

  const [health, history] = await Promise.allSettled([request("/health", {}, 8000), loadHistory()]);
  const online = health.status === "fulfilled";
  state.online = online;

  $("system-status").dataset.state = online ? "online" : "offline";
  $("system-status-text").textContent = online ? "Backend online" : "Backend offline";
  $("offline-notice").hidden = online;
  if (!online) $("offline-text").textContent = health.reason.message;

  setConnection("backend", online ? "online" : "offline", online ? "Online" : "Not reachable");
  const database = online ? readHealthField(health.value, /database|^db|sqlite/i) : null;
  if (database) setConnection("database", database.good ? "online" : "offline", database.good ? "Connected" : database.text || "Not connected");
  else if (history.status === "fulfilled") setConnection("database", "online", "History readable");
  else setConnection("database", online ? "offline" : "unknown", online ? "History not readable" : "Unknown");

  const model = online ? readHealthField(health.value, /model/i) : null;
  if (model) setConnection("model", model.good ? "online" : "offline", model.text || (model.good ? "Loaded" : "Not loaded"));
  else setConnection("model", "unknown", online ? "Not reported by /health" : "Unknown");
  $("history-refresh").classList.remove("is-busy");
}

/* ------------------------------------------------------------------
   HISTORY + DASHBOARD DATA
------------------------------------------------------------------- */
function showHistoryState(name) {
  ["loading", "empty", "error", "list"].forEach((part) => { $(`history-${part}`).hidden = part !== name; });
}

async function loadHistory() {
  try {
    state.history = normaliseHistory(await request("/history", {}, 15000));
    renderHistory();
    renderDashboard();
  } catch (error) {
    state.history = [];
    $("history-error-text").textContent = error.message;
    $("history-summary").textContent = "Every analysis saved in your SQLite database.";
    showHistoryState("error");
    renderDashboard("Saved analyses couldn't be loaded.");
    throw error;
  }
}

function shareBar(counts) {
  const bar = element("div", { className: "share-bar" });
  bar.setAttribute("aria-hidden", "true");
  fillShareBar(bar, counts);
  return bar;
}

function fillShareBar(bar, counts) {
  bar.replaceChildren(...CLASSES.flatMap((item, index) => {
    if (!counts || !counts[index]) return [];
    const part = element("i", { className: item.css });
    part.style.setProperty("--share", counts[index]);
    return [part];
  }));
}

function renderHistory() {
  const { history } = state;
  if (!history.length) { showHistoryState("empty"); return; }
  $("history-summary").textContent = `${formatNumber(history.length)} saved ${history.length === 1 ? "analysis" : "analyses"} in your SQLite database.`;
  $("history-list").replaceChildren(...history.map((entry, index) => {
    const time = element("time");
    if (entry.date) {
      time.append(
        element("b", { text: formatIST(entry.date, { day: "numeric", month: "short", year: "numeric" }) }),
        formatIST(entry.date, { hour: "2-digit", minute: "2-digit", hour12: true })
      );
    } else time.textContent = "No timestamp";

    const total = element("b", { text: formatNumber(entry.records) }, []);
    total.append(element("small", { text: " records" }));
    const card = element("article", { className: "entry glass" }, [
      element("div", { className: "entry-top" }, [element("h2", { text: entry.filename }), total]),
      element("p", { className: "entry-id", text: `Analysis ID ${entry.id ?? "not provided"}` })
    ]);
    if (entry.counts) {
      card.append(shareBar(entry.counts), element("ul", { className: "entry-classes" },
        CLASSES.map((item, i) => element("li", { className: item.css, text: `${item.key} ${formatNumber(entry.counts[i])}` }))));
    }
    const flagged = entry.counts ? (entry.counts[2] ? "c-ssh" : entry.counts[1] ? "c-ftp" : "c-benign") : "";
    const row = element("li", { className: flagged }, [time, card]);
    row.style.setProperty("--i", index);
    return row;
  }));
  showHistoryState("list");
}

function renderDashboard(problem) {
  const { history } = state;
  const totals = history.reduce((sum, entry) => entry.counts ? sum.map((n, i) => n + entry.counts[i]) : sum, [0, 0, 0]);
  const classified = totals.reduce((a, b) => a + b, 0);
  const records = history.reduce((sum, entry) => sum + (entry.records || 0), 0);

  animateNumber($("stat-analyses"), problem ? null : history.length);
  animateNumber($("stat-records"), problem ? null : records);
  CLASSES.forEach((item, i) => animateNumber($(`stat-${item.id}`), problem ? null : totals[i]));
  animateNumber($("distribution-total"), problem ? null : classified);

  $("distribution-legend").replaceChildren(...CLASSES.map((item, i) =>
    element("li", { className: item.css, text: item.key }, [])));
  [...$("distribution-legend").children].forEach((row, i) =>
    row.append(element("b", { text: classified ? formatShare(totals[i], classified) : "—" })));

  $("recent-list").replaceChildren(...(history.length
    ? history.slice(0, 4).map((entry) => {
      const when = entry.date
        ? formatIST(entry.date, {
            day: "numeric",
            month: "short",
            hour: "2-digit",
            minute: "2-digit",
            hour12: true
          })
        : `ID ${entry.id ?? "—"}`;
      const row = element("li", {}, [
        element("div", { className: "row" }, [element("b", { text: entry.filename, title: entry.filename }), element("span", { text: formatNumber(entry.records) })]),
        element("small", { text: when })
      ]);
      if (entry.counts) row.append(shareBar(entry.counts));
      return row;
    })
    : [element("li", { className: "plain", text: problem || "Nothing saved yet. Your first analysis will show up here." })]));

  $("activity-empty").textContent = problem || "No saved analyses yet.";
  $("activity-empty").hidden = history.length > 0;
  drawDoughnut("distribution-chart", totals);
  drawActivity(history.slice(0, 12).reverse());

  const latest = history.find((entry) => entry.counts);
  radarCounts = latest ? latest.counts : null;
  topologyCounts = classified ? totals : null;
  $("radar-caption").textContent = latest ? `Class mix of ${latest.filename}` : problem ? "No analysis data available" : "Waiting for your first analysis";
}

/* ------------------------------------------------------------------
   CHARTS (Chart.js)
------------------------------------------------------------------- */
const charts = {};
if (window.Chart) {
  window.Chart.defaults.color = "#a9b5dc";
  window.Chart.defaults.font.family = '"Hanken Grotesk", system-ui, sans-serif';
  window.Chart.defaults.font.size = 13;
  if (reducedMotion) window.Chart.defaults.animation = false;
}

function drawDoughnut(id, counts) {
  if (!window.Chart) return;
  if (charts[id]) charts[id].destroy();
  const empty = !counts.some(Boolean);
  charts[id] = new window.Chart($(id), {
    type: "doughnut",
    data: {
      labels: empty ? ["No data"] : CLASSES.map((item) => item.key),
      datasets: [{
        data: empty ? [1] : counts,
        backgroundColor: empty ? ["rgba(142,168,255,.14)"] : CLASSES.map((item) => item.color),
        borderWidth: 0, borderRadius: empty ? 0 : 7, spacing: empty ? 0 : 3, hoverOffset: 8
      }]
    },
    options: {
      cutout: "76%", layout: { padding: 8 },
      animation: reducedMotion ? false : { duration: 1500, easing: "easeOutQuart" },
      plugins: { legend: { display: false }, tooltip: { enabled: !empty, displayColors: false, callbacks: { label: (item) => `${formatNumber(item.raw)} records` } } }
    }
  });
}

function drawActivity(entries) {
  if (!window.Chart) return;
  if (charts.activity) charts.activity.destroy();
  $("activity-chart").hidden = !entries.length;
  if (!entries.length) { charts.activity = null; return; }
  charts.activity = new window.Chart($("activity-chart"), {
    type: "bar",
    data: {
      labels: entries.map((entry) => entry.filename),
      datasets: CLASSES.map((item, i) => ({
        label: item.key, data: entries.map((entry) => (entry.counts ? entry.counts[i] : 0)),
        backgroundColor: item.color, borderRadius: 4, maxBarThickness: 30
      }))
    },
    options: {
      maintainAspectRatio: false,
      animation: reducedMotion ? false : { duration: 1100, easing: "easeOutQuart", delay: (context) => context.dataIndex * 60 },
      interaction: { mode: "index", intersect: false },
      scales: {
        x: { stacked: true, ticks: { display: false }, grid: { display: false }, border: { color: "rgba(142,168,255,.25)" } },
        y: { stacked: true, grid: { color: "rgba(142,168,255,.1)" }, border: { display: false }, ticks: { maxTicksLimit: 5, precision: 0, callback: (value) => Intl.NumberFormat("en-US", { notation: "compact" }).format(value) } }
      },
      plugins: { legend: { display: false } }
    }
  });
}

/* ------------------------------------------------------------------
   UPLOAD + REPORT
------------------------------------------------------------------- */
function showUploadError(message) {
  $("upload-error").textContent = message || "";
  $("upload-error").hidden = !message;
}

function selectFile(file) {
  showUploadError("");
  let accepted = file || null;
  if (accepted && !/\.csv$/i.test(accepted.name)) {
    showUploadError(`${accepted.name} isn't a CSV. Choose a file ending in .csv.`);
    accepted = null;
  } else if (accepted && accepted.size === 0) {
    showUploadError(`${accepted.name} is empty. Choose a CSV that contains records.`);
    accepted = null;
  }
  state.file = accepted;
  $("file-input").value = "";
  $("file-chip").hidden = !accepted;
  $("file-none").hidden = Boolean(accepted);
  $("analyse-button").disabled = !accepted;
  $("dropzone-title").textContent = accepted ? "Ready to analyse" : "Drop your CSV here";
  if (accepted) {
    $("file-name").textContent = accepted.name;
    $("file-size").textContent = formatBytes(accepted.size);
  }
}

async function analyseFile(event) {
  event.preventDefault();
  if (!state.file || state.busy) return;
  state.busy = true;
  showUploadError("");
  $("report").hidden = true;
  $("upload-form").hidden = true;
  $("processing").hidden = false;
  $("processing-file").textContent = `${state.file.name}, ${formatBytes(state.file.size)}`;
  const started = performance.now();
  $("processing-time").textContent = "0.0";
  const timer = setInterval(() => { $("processing-time").textContent = ((performance.now() - started) / 1000).toFixed(1); }, 100);

  try {
    const form = new FormData();
    form.append(UPLOAD_FIELD, state.file);
    const result = await request("/predict", { method: "POST", body: form });
    renderReport(result);
    selectFile(null);
    refreshData();
  } catch (error) {
    showUploadError(error.message);
  } finally {
    clearInterval(timer);
    state.busy = false;
    $("processing").hidden = true;
    $("upload-form").hidden = false;
  }
  if (!$("report").hidden && state.view === "analyse") {
    $("report").scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth" });
    $("report-finding").focus({ preventScroll: true });
  }
}

function describeFinding(counts, total) {
  if (!counts) return "The analysis finished, but the backend returned no class counts.";
  const flagged = counts[1] + counts[2];
  if (!flagged) return `All ${formatNumber(total)} records were classified as BENIGN.`;
  const names = counts[1] && counts[2] ? "FTP-Patator or SSH-Patator" : counts[1] ? "FTP-Patator" : "SSH-Patator";
  return `${formatNumber(flagged)} of ${formatNumber(total)} records were classified as ${names}.`;
}

function renderReport(result) {
  const entry = normalise(result);
  const counts = entry.counts || [0, 0, 0];
  const total = counts.reduce((a, b) => a + b, 0);
  $("report").hidden = false;
  $("report-filename").textContent = entry.filename;
  $("report-finding").textContent = describeFinding(entry.counts, total);
  $("report-id").textContent = entry.id ?? "Not provided";
  animateNumber($("report-records"), entry.records);
  animateNumber($("report-total"), total);
  fillShareBar($("report-bar"), counts);
  $("report-classes").replaceChildren(...CLASSES.map((item, i) => {
    const number = element("b", { text: "0" });
    animateNumber(number, counts[i]);
    return element("div", { className: item.css }, [element("div", {}, [element("span", { text: item.key }), element("p", { text: item.meaning })]), number, element("small", { text: formatShare(counts[i], total) })]);
  }));
  drawDoughnut("report-chart", counts);
  renderEvaluation(result.evaluation);
  renderPreview(result.prediction_preview);
}

function flatten(value, path = "") {
  if (value === null || value === undefined) return [];
  if (typeof value !== "object") return [[path || "result", typeof value === "number" && !Number.isInteger(value) ? value.toFixed(4) : String(value)]];
  if (Array.isArray(value)) return [[path, JSON.stringify(value)]];
  return Object.entries(value).flatMap(([key, item]) => flatten(item, path ? `${path}, ${key.replace(/_/g, " ")}` : key.replace(/_/g, " ")));
}

function renderEvaluation(evaluation) {
  const rows = flatten(evaluation);
  $("report-evaluation").hidden = rows.length === 0;
  $("evaluation-list").replaceChildren(...rows.map(([name, value]) => element("div", {}, [element("dt", { text: name }), element("dd", { text: value })])));
}

function previewCell(value) {
  const match = CLASSES.find((item) => simplify(item.key) === simplify(value));
  if (match) return element("td", {}, [element("span", { className: `tag ${match.css}`, text: match.key })]);
  return element("td", { text: value === null || value === undefined ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value) });
}

function renderPreview(preview) {
  const items = Array.isArray(preview) ? preview : preview && typeof preview === "object" ? Object.entries(preview).map(([row, prediction]) => ({ row, prediction })) : [];
  if (!items.length) {
    $("prediction-preview").replaceChildren(element("p", { text: "The backend returned no preview rows for this file." }));
    return;
  }
  const rows = items.map((item, index) => (item && typeof item === "object" && !Array.isArray(item) ? item : { record: index + 1, prediction: item }));
  const columns = [...new Set(rows.flatMap(Object.keys))];
  $("prediction-preview").replaceChildren(element("table", {}, [
    element("thead", {}, [element("tr", {}, columns.map((name) => element("th", { text: name.replace(/_/g, " ") })))]),
    element("tbody", {}, rows.map((row) => element("tr", {}, columns.map((name) => previewCell(row[name])))))
  ]));
}

/* ------------------------------------------------------------------
   ANIMATED CANVASES: radar and topology
------------------------------------------------------------------- */
let radarCounts = null;
let topologyCounts = null;
const surfaces = [];

function addSurface(canvas, draw) {
  const surface = { canvas, draw, visible: false };
  new IntersectionObserver(([entry]) => { surface.visible = entry.isIntersecting; }).observe(canvas);
  surfaces.push(surface);
}

function drawSurfaces(time) {
  surfaces.forEach(({ canvas, draw, visible }) => {
    if (!visible) return;
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    if (canvas.width !== Math.round(width * ratio) || canvas.height !== Math.round(height * ratio)) {
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    draw(ctx, width, height, time);
  });
}

function glowDot(ctx, x, y, radius, color, alpha) {
  const halo = ctx.createRadialGradient(x, y, 0, x, y, radius * 5);
  halo.addColorStop(0, color);
  halo.addColorStop(1, "transparent");
  ctx.globalAlpha = alpha * 0.42;
  ctx.fillStyle = halo;
  ctx.beginPath(); ctx.arc(x, y, radius * 5, 0, Math.PI * 2); ctx.fill();
  ctx.globalAlpha = alpha;
  ctx.fillStyle = color;
  ctx.beginPath(); ctx.arc(x, y, radius, 0, Math.PI * 2); ctx.fill();
  ctx.globalAlpha = 1;
}

/* Detection points are illustrative positions, not live packet locations. */
function radarPoints(counts) {
  if (!counts) return Array(16).fill("#4ff0ff");
  const total = counts.reduce((a, b) => a + b, 0) || 1;
  return CLASSES.flatMap((item, i) => Array(counts[i] ? Math.max(2, Math.round((counts[i] / total) * 30)) : 0).fill(item.color));
}

function drawRadar(ctx, width, height, time, counts, speed) {
  const cx = width / 2, cy = height / 2, radius = Math.min(width, height) / 2 - 5;
  const sweep = (time * speed) % (Math.PI * 2);

  for (let ring = 1; ring <= 5; ring++) {
    ctx.strokeStyle = ring === 5 ? "rgba(79,240,255,.9)" : ring % 2 ? "rgba(79,200,255,.32)" : "rgba(164,112,255,.42)";
    ctx.lineWidth = ring === 5 ? 1.6 : 1;
    ctx.beginPath(); ctx.arc(cx, cy, (radius * 0.9 * ring) / 5, 0, Math.PI * 2); ctx.stroke();
  }
  for (let tick = 0; tick < 120; tick++) {
    const angle = (tick / 120) * Math.PI * 2;
    const inner = tick % 10 ? 0.94 : 0.92;
    ctx.strokeStyle = tick % 10 ? "rgba(120,160,255,.4)" : "rgba(79,240,255,.95)";
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(angle) * radius * inner, cy + Math.sin(angle) * radius * inner);
    ctx.lineTo(cx + Math.cos(angle) * radius * 0.975, cy + Math.sin(angle) * radius * 0.975);
    ctx.stroke();
  }
  ctx.strokeStyle = "rgba(120,160,255,.2)";
  for (let spoke = 0; spoke < 6; spoke++) {
    const angle = (spoke / 6) * Math.PI;
    ctx.beginPath();
    ctx.moveTo(cx - Math.cos(angle) * radius * 0.9, cy - Math.sin(angle) * radius * 0.9);
    ctx.lineTo(cx + Math.cos(angle) * radius * 0.9, cy + Math.sin(angle) * radius * 0.9);
    ctx.stroke();
  }
  ctx.lineWidth = 3;
  ctx.strokeStyle = "rgba(184,112,255,.9)";
  [0, 2.1, 4.2].forEach((offset) => {
    ctx.beginPath(); ctx.arc(cx, cy, radius * 0.81, offset - time * 0.22, offset + 0.55 - time * 0.22); ctx.stroke();
  });

  const beam = ctx.createConicGradient(sweep, cx, cy);
  beam.addColorStop(0, "rgba(79,240,255,0)");
  beam.addColorStop(0.68, "rgba(130,80,255,0)");
  beam.addColorStop(0.88, "rgba(72,120,255,.26)");
  beam.addColorStop(1, "rgba(79,240,255,.7)");
  ctx.fillStyle = beam;
  ctx.beginPath(); ctx.arc(cx, cy, radius * 0.9, 0, Math.PI * 2); ctx.fill();
  ctx.strokeStyle = "#c9fbff";
  ctx.lineWidth = 2;
  ctx.shadowColor = "#4ff0ff";
  ctx.shadowBlur = 16;
  ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(sweep) * radius * 0.9, cy + Math.sin(sweep) * radius * 0.9); ctx.stroke();
  ctx.shadowBlur = 0;

  const random = seededRandom(4217);
  radarPoints(counts).forEach((color) => {
    const angle = random() * Math.PI * 2;
    const distance = (0.17 + Math.sqrt(random()) * 0.66) * radius;
    const since = (sweep - angle + Math.PI * 2) % (Math.PI * 2);
    const heat = Math.exp(-since * 0.75);
    const x = cx + Math.cos(angle) * distance, y = cy + Math.sin(angle) * distance;
    glowDot(ctx, x, y, 2.2 + heat * 1.8, color, 0.35 + heat * 0.65);
    if (heat > 0.35) {
      ctx.globalAlpha = (heat - 0.35) * 1.2;
      ctx.strokeStyle = color; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(x, y, 6 + (1 - heat) * 22, 0, Math.PI * 2); ctx.stroke();
      ctx.globalAlpha = 1;
    }
  });
  glowDot(ctx, cx, cy, 4, "#c9fbff", 1);
}

const TOPOLOGY_NODES = {
  csv: { x: 0.09, y: 0.42, r: 11, label: "CSV dataset", color: "#4ff0ff" },
  api: { x: 0.33, y: 0.42, r: 14, label: "FastAPI", color: "#3d7bff" },
  database: { x: 0.33, y: 0.86, r: 11, label: "SQLite", color: "#4ff0ff" },
  forest: { x: 0.6, y: 0.46, r: 18, label: "Random Forest", color: "#a45cff" },
  benign: { x: 0.88, y: 0.14, r: 10, label: "BENIGN", color: "#2ef2a0", share: 0 },
  ftp: { x: 0.88, y: 0.46, r: 10, label: "FTP-Patator", color: "#ff9a3d", share: 1 },
  ssh: { x: 0.88, y: 0.8, r: 10, label: "SSH-Patator", color: "#ff4d6d", share: 2 }
};
const TOPOLOGY_LINKS = [["csv", "api"], ["api", "forest"], ["forest", "benign"], ["forest", "ftp"], ["forest", "ssh"], ["api", "database"]];

function drawTopology(ctx, width, height, time) {
  const at = (node) => [node.x * width, node.y * (height - 30)];
  const live = state.online === true;
  const [fx, fy] = at(TOPOLOGY_NODES.forest);

  const random = seededRandom(913);
  const trees = Array.from({ length: 46 }, (_, i) => {
    const angle = i * 2.39996 + time * 0.045;
    const distance = 0.36 + Math.sqrt(i / 46) * 0.64;
    return [fx + Math.cos(angle) * distance * Math.min(width * 0.18, 150), fy + Math.sin(angle) * distance * height * 0.36, random()];
  });
  trees.forEach(([x, y], i) => {
    for (let j = i + 1; j < trees.length; j++) {
      const gap = Math.hypot(x - trees[j][0], y - trees[j][1]);
      if (gap > 58) continue;
      ctx.strokeStyle = `rgba(158,124,255,${(1 - gap / 58) * 0.55})`;
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(trees[j][0], trees[j][1]); ctx.stroke();
    }
  });
  trees.forEach(([x, y, phase]) => glowDot(ctx, x, y, 1.7, phase > 0.5 ? "#7fb2ff" : "#c08bff", 0.45 + 0.4 * Math.sin(time * 2 + phase * 20)));

  TOPOLOGY_LINKS.forEach(([from, to], index) => {
    const [x1, y1] = at(TOPOLOGY_NODES[from]), [x2, y2] = at(TOPOLOGY_NODES[to]);
    const middle = (x1 + x2) / 2;
    const vertical = Math.abs(x1 - x2) < 2;
    const c1 = vertical ? [x1, y1] : [middle, y1], c2 = vertical ? [x2, y2] : [middle, y2];
    const stroke = ctx.createLinearGradient(x1, y1, x2, y2 + 0.01);
    stroke.addColorStop(0, TOPOLOGY_NODES[from].color);
    stroke.addColorStop(1, TOPOLOGY_NODES[to].color);
    ctx.globalAlpha = live ? 0.65 : 0.4;
    ctx.strokeStyle = stroke; ctx.lineWidth = 1.7;
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.bezierCurveTo(...c1, ...c2, x2, y2); ctx.stroke();
    ctx.globalAlpha = 1;
    for (let packet = 0; packet < 4; packet++) {
      const p = (time * (live ? 0.3 : 0.12) + packet / 4 + index * 0.13) % 1, q = 1 - p;
      const x = q * q * q * x1 + 3 * q * q * p * c1[0] + 3 * q * p * p * c2[0] + p * p * p * x2;
      const y = q * q * q * y1 + 3 * q * q * p * c1[1] + 3 * q * p * p * c2[1] + p * p * p * y2;
      glowDot(ctx, x, y, 2.4, TOPOLOGY_NODES[to].color, Math.sin(p * Math.PI));
    }
  });

  const total = topologyCounts ? topologyCounts.reduce((a, b) => a + b, 0) : 0;
  Object.values(TOPOLOGY_NODES).forEach((node, index) => {
    const [x, y] = at(node);
    const size = node.r + (total && node.share !== undefined ? (topologyCounts[node.share] / total) * 8 : 0);
    const pulse = (time * 0.55 + index * 0.21) % 1;
    ctx.strokeStyle = node.color; ctx.lineWidth = 1.2;
    ctx.globalAlpha = (1 - pulse) * 0.7;
    ctx.beginPath(); ctx.arc(x, y, size + pulse * 20, 0, Math.PI * 2); ctx.stroke();
    ctx.globalAlpha = 1;
    glowDot(ctx, x, y, size * 0.46, node.color, 0.95);
    ctx.fillStyle = "rgba(6,9,34,.5)"; ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.arc(x, y, size, 0, Math.PI * 2); ctx.stroke();
    ctx.font = `600 ${width < 460 ? 12 : 14}px "Hanken Grotesk", sans-serif`;
    ctx.textAlign = "center";
    ctx.lineWidth = 5; ctx.strokeStyle = "rgba(8,11,42,.85)"; ctx.lineJoin = "round";
    const half = ctx.measureText(node.label).width / 2 + 3;
    const labelX = Math.min(width - half, Math.max(half, x));
    ctx.strokeText(node.label, labelX, y + size + 20);
    ctx.fillStyle = "#e7edff";
    ctx.fillText(node.label, labelX, y + size + 20);
  });
}

/* ------------------------------------------------------------------
   THE EARTH (Three.js)
------------------------------------------------------------------- */
const GLSL_SURFACE = `
  varying vec2 vUv; varying vec3 vNormalView; varying vec3 vEye;
  void main() {
    vUv = uv;
    vNormalView = normalize(normalMatrix * normal);
    vec4 position4 = modelViewMatrix * vec4(position, 1.0);
    vEye = normalize(-position4.xyz);
    gl_Position = projectionMatrix * position4;
  }`;

const GLSL_EARTH = `
  uniform sampler2D uWater; uniform sampler2D uNight; uniform float uReady; uniform float uTime;
  varying vec2 vUv; varying vec3 vNormalView; varying vec3 vEye;
  float landAt(vec2 p) { return 1.0 - texture2D(uWater, p).r; }
  void main() {
    vec3 cyan = vec3(.31, .94, 1.), blue = vec3(.16, .42, 1.), violet = vec3(.66, .3, 1.);
    float facing = max(dot(vNormalView, vEye), 0.0);
    float light = max(dot(vNormalView, normalize(vec3(-.55, .5, .7))), 0.0);
    float side = smoothstep(-.75, .85, vNormalView.x - vNormalView.y * .4);
    vec3 tint = mix(mix(cyan, blue, smoothstep(0., .55, side)), violet, smoothstep(.45, 1., side));

    float rows = 190.0;
    float row = floor(vUv.y * rows);
    float cols = floor(rows * 2.0 * cos(((row + .5) / rows - .5) * 3.14159265)) + 1.0;
    vec2 cell = vec2(fract(vUv.x * cols), fract(vUv.y * rows));
    vec2 centre = vec2((floor(vUv.x * cols) + .5) / cols, (row + .5) / rows);
    float dotShape = smoothstep(.46, .2, length(cell - .5));
    float land = landAt(vUv);
    float dots = dotShape * step(.5, landAt(centre));

    vec2 e = vec2(.0011, 0.);
    float coast = abs(landAt(vUv + e) - landAt(vUv - e)) + abs(landAt(vUv + e.yx) - landAt(vUv - e.yx));
    vec2 grid = abs(fract(vUv * vec2(24., 12.)) - .5);
    float lines = smoothstep(.488, .5, max(grid.x, grid.y));

    vec3 ocean = mix(vec3(.012, .03, .125), vec3(.02, .12, .36), light) + tint * lines * .13;
    vec3 colour = ocean;
    colour += tint * land * (.1 + light * .3) * uReady;
    colour += tint * dots * (.35 + light * .95) * uReady;
    colour += mix(tint, vec3(1.), .35) * clamp(coast, 0., 1.) * .75 * uReady;

    float city = max(texture2D(uNight, vUv).r - .22, 0.0);
    colour += vec3(1., .82, .62) * city * 1.7 * uReady;

    float band = fract(uTime * .07);
    colour += cyan * exp(-abs(vUv.y - band) * 60.) * .28;

    colour += tint * pow(1. - facing, 2.6) * 1.25;
    colour *= .5 + .5 * smoothstep(0., .45, facing) + pow(1. - facing, 3.) * .5;
    gl_FragColor = vec4(colour, 1.);
  }`;

const GLSL_ATMOSPHERE = `
  varying vec2 vUv; varying vec3 vNormalView; varying vec3 vEye;
  void main() {
    float glow = pow(clamp(-dot(vNormalView, vEye) / .553, 0., 1.), 3.2);
    vec3 colour = mix(vec3(.2, .8, 1.), vec3(.6, .25, 1.), smoothstep(-.6, .8, vNormalView.x));
    gl_FragColor = vec4(colour, glow * .72);
  }`;

const GLSL_TRAIL = `
  uniform float uTime; uniform float uSpeed; uniform float uOffset; uniform float uBase; uniform vec3 uColour;
  varying vec2 vUv;
  void main() {
    float trail = exp(-fract(uTime * uSpeed + uOffset - vUv.x) * 7.);
    gl_FragColor = vec4(mix(uColour, vec3(1.), trail * .6), uBase + trail * .95);
  }`;

const HUBS = [[28.6, 77.2], [19, 72.8], [1.3, 103.8], [35.7, 139.7], [51.5, -0.1], [50.1, 8.7], [25.2, 55.3], [-33.9, 151.2], [40.7, -74], [37.8, -122.4], [-23.5, -46.6], [-1.3, 36.8], [59.3, 18.1], [-26.2, 28], [22.3, 114.2], [19.4, -99.1]];
const ROUTES = [[0, 4], [0, 6], [1, 2], [2, 7], [0, 3], [6, 5], [4, 8], [8, 9], [9, 3], [8, 10], [11, 6], [13, 10], [12, 0], [14, 1], [15, 4], [13, 2], [5, 14], [11, 0]];

function createEarth() {
  const THREE = window.THREE;
  if (!THREE) return null;
  const canvas = $("earth-canvas");
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: "high-performance" });
  } catch {
    return null;
  }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(24, 1, 0.1, 60);
  camera.position.z = 11;
  const halfHeight = Math.tan((12 * Math.PI) / 180) * 11;
  const clock = { value: 0 };
  const glow = { transparent: true, depthWrite: false, blending: THREE.AdditiveBlending };

  const root = new THREE.Group();
  const globe = new THREE.Group();
  const tilt = new THREE.Group();
  tilt.rotation.set(0.3, 0, -0.18);
  tilt.add(globe);
  root.add(tilt);
  scene.add(root);

  const uniforms = { uWater: { value: null }, uNight: { value: null }, uReady: { value: 0 }, uTime: clock };
  globe.add(new THREE.Mesh(new THREE.SphereGeometry(1, 96, 64), new THREE.ShaderMaterial({ uniforms, vertexShader: GLSL_SURFACE, fragmentShader: GLSL_EARTH })));
  root.add(new THREE.Mesh(new THREE.SphereGeometry(1.2, 64, 48), new THREE.ShaderMaterial({ ...glow, side: THREE.BackSide, vertexShader: GLSL_SURFACE, fragmentShader: GLSL_ATMOSPHERE })));

  let texturesReady = false;
  const loader = new THREE.TextureLoader();
  loader.setCrossOrigin("anonymous");
  Promise.all([loader.loadAsync(`${TEXTURE_URL}earth-water.png`), loader.loadAsync(`${TEXTURE_URL}earth-night.jpg`)]).then(([water, night]) => {
    [water, night].forEach((texture) => { texture.generateMipmaps = false; texture.minFilter = THREE.LinearFilter; });
    uniforms.uWater.value = water;
    uniforms.uNight.value = night;
    texturesReady = true;
  }).catch(() => console.warn("Earth textures could not load. Check the internet connection."));

  const trailMaterial = (colour, speed, offset, base) => new THREE.ShaderMaterial({
    ...glow, vertexShader: GLSL_SURFACE, fragmentShader: GLSL_TRAIL,
    uniforms: { uTime: clock, uSpeed: { value: speed }, uOffset: { value: offset }, uBase: { value: base }, uColour: { value: new THREE.Color(colour) } }
  });

  const place = ([lat, lng], radius) => {
    const phi = ((90 - lat) * Math.PI) / 180, theta = ((lng + 180) * Math.PI) / 180;
    return new THREE.Vector3(-radius * Math.sin(phi) * Math.cos(theta), radius * Math.cos(phi), radius * Math.sin(phi) * Math.sin(theta));
  };
  const palette = ["#4ff0ff", "#a45cff", "#3d9bff", "#ff62c8", "#2ef2a0"];

  ROUTES.forEach(([from, to], index) => {
    const start = place(HUBS[from], 1.004), end = place(HUBS[to], 1.004);
    const lift = 1.04 + start.distanceTo(end) * 0.36;
    const lean = (t) => start.clone().lerp(end, t).normalize().multiplyScalar(lift);
    const curve = new THREE.CubicBezierCurve3(start, lean(0.28), lean(0.72), end);
    globe.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 64, 0.0036, 5), trailMaterial(palette[index % palette.length], 0.16 + (index % 5) * 0.03, index * 0.37, 0.24)));
  });

  const hubGeometry = new THREE.BufferGeometry().setFromPoints(HUBS.map((hub) => place(hub, 1.012)));
  const hubUniforms = { uTime: clock, uSize: { value: 30 } };
  globe.add(new THREE.Points(hubGeometry, new THREE.ShaderMaterial({
    ...glow, uniforms: hubUniforms,
    vertexShader: `uniform float uSize; varying float vPhase;
      void main() { vPhase = fract(position.x * 7.3 + position.y * 3.1); gl_PointSize = uSize; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }`,
    fragmentShader: `uniform float uTime; varying float vPhase;
      void main() {
        float d = length(gl_PointCoord - .5) * 2.; float pulse = fract(uTime * .45 + vPhase);
        float ring = smoothstep(.12, 0., abs(d - pulse)) * (1. - pulse);
        gl_FragColor = vec4(mix(vec3(.35, .95, 1.), vec3(1.), smoothstep(.3, 0., d)), smoothstep(.24, .1, d) + ring * .9);
      }`
  })));

  [[1.34, 1.32, 0.35, "#4ff0ff", 0.07], [1.5, 1.75, -0.5, "#a45cff", 0.05], [1.68, 1.45, 0.12, "#3d7bff", 0.035]].forEach(([radius, rx, ry, colour, speed], index) => {
    const orbit = new THREE.Mesh(new THREE.TorusGeometry(radius, 0.0032, 5, 220), trailMaterial(colour, speed, index * 0.4, 0.2));
    orbit.rotation.set(rx, ry, 0);
    root.add(orbit);
  });

  const random = seededRandom(77);
  const positions = [], colours = [];
  for (let i = 0; i < 1100; i++) {
    positions.push((random() - 0.5) * 16, (random() - 0.5) * 9, -6 + random() * 10);
    const colour = new THREE.Color(palette[Math.floor(random() * 3)]).lerp(new THREE.Color("#fff"), random() * 0.6);
    colours.push(colour.r, colour.g, colour.b);
  }
  const dust = new THREE.BufferGeometry();
  dust.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  dust.setAttribute("color", new THREE.Float32BufferAttribute(colours, 3));
  const particles = new THREE.Points(dust, new THREE.ShaderMaterial({
    ...glow, vertexColors: true, uniforms: { uTime: clock },
    vertexShader: `uniform float uTime; varying vec3 vColour; varying float vAlpha;
      void main() { vColour = color; vec4 p = modelViewMatrix * vec4(position, 1.); vAlpha = .35 + .35 * sin(uTime + position.x * 9.); gl_PointSize = 34. / -p.z; gl_Position = projectionMatrix * p; }`,
    fragmentShader: `varying vec3 vColour; varying float vAlpha; void main() { gl_FragColor = vec4(vColour, smoothstep(.5, 0., length(gl_PointCoord - .5)) * vAlpha); }`
  }));
  scene.add(particles);

  const composition = (width, height) => {
    const small = width <= 760;
    if (state.view === "analyse") return small ? { x: 0.5, y: 1, r: width * 0.6 } : { x: 0.1, y: 0.98, r: height * 0.5 };
    if (state.view === "history") return small ? { x: 1, y: 0.2, r: width * 0.5 } : { x: 0.95, y: 0.55, r: height * 0.48 };
    return small
      ? { x: 0.56, y: (500 - window.scrollY * 0.8) / height, r: width * 0.44 }
      : { x: 0.585, y: 0.465 - (window.scrollY / height) * 0.35, r: Math.min(height * 0.385, width * 0.27) };
  };
  let current = null;
  let size = "";
  const pointer = { x: 0, y: 0 };
  window.addEventListener("pointermove", (event) => {
    pointer.x = event.clientX / window.innerWidth - 0.5;
    pointer.y = event.clientY / window.innerHeight - 0.5;
  });

  return (time) => {
    const width = window.innerWidth, height = window.innerHeight;
    if (size !== `${width}x${height}`) {
      size = `${width}x${height}`;
      renderer.setSize(width, height, false);
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
    }
    const target = composition(width, height);
    if (!current || reducedMotion) current = target;
    ["x", "y", "r"].forEach((key) => { current[key] += (target[key] - current[key]) * 0.06; });
    const unit = (halfHeight * 2) / height;
    root.position.set((current.x - 0.5) * width * unit, (0.5 - current.y) * height * unit, 0);
    root.scale.setScalar(current.r * unit);
    hubUniforms.uSize.value = Math.max(16, current.r * 0.095) * renderer.getPixelRatio();

    clock.value = time;
    if (texturesReady) uniforms.uReady.value = reducedMotion ? 1 : Math.min(1, uniforms.uReady.value + 0.012);
    globe.rotation.y = -2.9 + time * 0.045;
    if (!reducedMotion) {
      root.rotation.y += (pointer.x * 0.22 - root.rotation.y) * 0.04;
      root.rotation.x += (pointer.y * 0.16 - root.rotation.x) * 0.04;
      particles.rotation.y = Math.sin(time * 0.03) * 0.12;
      particles.position.y = Math.sin(time * 0.1) * 0.12;
    }
    canvas.style.opacity = state.view === "dashboard" ? Math.max(0.4, 1 - (window.scrollY / height) * 0.7) : 0.62;
    renderer.render(scene, camera);
  };
}

/* ------------------------------------------------------------------
   NAVIGATION
------------------------------------------------------------------- */
const VIEWS = { dashboard: "Dashboard", analyse: "Traffic analysis", history: "Analysis history" };

function showView(name, moveFocus) {
  const view = VIEWS[name] ? name : "dashboard";
  const changed = view !== state.view;
  state.view = view;
  document.body.dataset.view = view;
  document.title = `${VIEWS[view]} | Sentinel AI`;
  Object.keys(VIEWS).forEach((key) => {
    $(`view-${key}`).hidden = key !== view;
    $(`view-${key}`).classList.toggle("is-active", key === view);
  });
  document.querySelectorAll(".nav a").forEach((link) => {
    if (link.dataset.go === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  if (changed) window.scrollTo(0, 0);
  if (changed && moveFocus) $(`title-${view}`).focus({ preventScroll: true });
}

/* ------------------------------------------------------------------
   START
------------------------------------------------------------------- */
document.querySelectorAll("[data-go]").forEach((link) => link.addEventListener("click", (event) => {
  if (event.ctrlKey || event.metaKey || event.shiftKey) return;
  event.preventDefault();
  showView(link.dataset.go, true);
  window.location.hash = link.dataset.go;
}));
window.addEventListener("hashchange", () => {
  const name = window.location.hash.slice(1);
  if (name !== "main") showView(name, true);
});

window.addEventListener("scroll", () => {
  document.body.style.setProperty("--bar", window.scrollY > 24 ? 1 : 0);
}, { passive: true });

["system-status", "retry-connection", "history-refresh", "history-retry"].forEach((id) => $(id).addEventListener("click", refreshData));

const dropzone = $("dropzone");
$("file-input").addEventListener("change", (event) => selectFile(event.target.files[0]));
$("file-remove").addEventListener("click", () => selectFile(null));
$("upload-form").addEventListener("submit", analyseFile);
$("analyse-another").addEventListener("click", () => {
  $("report").hidden = true;
  window.scrollTo({ top: 0, behavior: reducedMotion ? "auto" : "smooth" });
  $("file-input").focus({ preventScroll: true });
});
["dragenter", "dragover"].forEach((type) => dropzone.addEventListener(type, (event) => { event.preventDefault(); dropzone.classList.add("is-over"); }));
["dragleave", "drop"].forEach((type) => dropzone.addEventListener(type, (event) => { event.preventDefault(); dropzone.classList.remove("is-over"); }));
dropzone.addEventListener("drop", (event) => selectFile(event.dataTransfer.files[0]));
["dragover", "drop"].forEach((type) => window.addEventListener(type, (event) => event.preventDefault()));

$("conn-address").textContent = API_BASE_URL;
addSurface($("radar-canvas"), (ctx, w, h, time) => drawRadar(ctx, w, h, time, radarCounts, 1.05));
addSurface($("processing-canvas"), (ctx, w, h, time) => drawRadar(ctx, w, h, time, null, 2.4));
addSurface($("topology-canvas"), drawTopology);

const drawEarth = createEarth();
function animate(now) {
  const time = reducedMotion ? 4 : now / 1000;
  if (drawEarth) drawEarth(time);
  drawSurfaces(time);
  if (reducedMotion) setTimeout(() => requestAnimationFrame(animate), 250);
  else requestAnimationFrame(animate);
}
requestAnimationFrame(animate);

showView(window.location.hash.slice(1), false);
refreshData();
