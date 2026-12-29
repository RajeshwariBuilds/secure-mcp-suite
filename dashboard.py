"""Local dashboard: audit log + security report.

Koi compiled library nahi chahiye (sirf starlette + uvicorn, jo servers ke saath pehle se hain).
Chalao:  python dashboard.py   phir browser mein http://127.0.0.1:8500 kholo.

Safety: sirf 127.0.0.1 par sunta hai, Host header check karta hai (DNS rebinding se bachne ke liye),
page strict CSP (nonce) ke saath aata hai, aur audit data ko hamesha textContent se dikhata hai
(kabhi innerHTML nahi), kyunki audit log mein attacker ke bheje hue strings hote hain."""
import json
import os
import secrets
from collections import Counter
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from audit import AUDIT_PATH

BASE = Path(__file__).resolve().parent
REPORT_PATH = Path(os.getenv("ATTACK_REPORT") or BASE / "attack_report.json")
PORT = int(os.getenv("DASHBOARD_PORT", "8500"))
MAX_RECORDS = 1000
BLOCKED_OUTCOMES = {"denied_auth", "denied_scope", "blocked_by_guard", "rate_limited", "too_large"}


# ------------------------------------------------------------------ data
def read_audit(limit: int = MAX_RECORDS):
    if not AUDIT_PATH.exists():
        return [], 0, False
    text = AUDIT_PATH.read_text(encoding="utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()][-limit:]
    rows, bad = [], 0
    for line in lines:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(obj, dict):
            rows.append(obj)
        else:
            bad += 1
    rows.sort(key=lambda r: str(r.get("ts", "")))  # alag processes ki lines mix ho sakti hain
    return rows, bad, True


def percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(p / 100 * (len(ordered) - 1))))]


def summarize(rows):
    outcomes = Counter(str(r.get("outcome", "?")) for r in rows)
    roles = Counter(str(r.get("role", "?")) for r in rows)
    tools = Counter(str(r.get("tool") or "-") for r in rows)
    latencies = [r["duration_ms"] for r in rows
                 if r.get("outcome") == "allowed" and isinstance(r.get("duration_ms"), (int, float))]
    return {
        "total": len(rows),
        "outcomes": dict(outcomes),
        "roles": dict(roles),
        "tools": dict(tools),
        "blocked": sum(outcomes[o] for o in BLOCKED_OUTCOMES),
        "allowed_calls": len(latencies),
        "avg_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "p50_ms": percentile(latencies, 50),
        "p95_ms": percentile(latencies, 95),
    }


async def api_audit(request):
    rows, bad, exists = read_audit()
    return JSONResponse({"exists": exists, "file": AUDIT_PATH.name, "bad_lines": bad,
                         "records": rows, "summary": summarize(rows)})


async def api_report(request):
    if not REPORT_PATH.exists():
        return JSONResponse({"missing": True})
    try:
        return JSONResponse(json.loads(REPORT_PATH.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return JSONResponse({"missing": True, "error": "attack_report.json valid JSON nahi hai"})


# ------------------------------------------------------------------ page
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>secure-mcp-suite dashboard</title>
<style nonce="__NONCE__">
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2330;--muted:#667085;--line:#e4e7ec;--track:#eef0f4;
--ok:#12a150;--block:#2563eb;--warn:#d97706;--bad:#dc2626;--info:#7c3aed}
@media (prefers-color-scheme: dark){:root{--bg:#0f1218;--card:#171b24;--text:#e7eaf0;--muted:#98a2b3;
--line:#2a3140;--track:#232a38;--ok:#34d399;--block:#60a5fa;--warn:#fbbf24;--bad:#f87171;--info:#a78bfa}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text)}
[hidden]{display:none!important}
header{padding:18px 24px 8px;display:flex;flex-wrap:wrap;gap:8px 24px;align-items:baseline}
h1{font-size:20px;margin:0}
.sub{color:var(--muted)}
nav{display:flex;gap:6px;padding:8px 24px;border-bottom:1px solid var(--line);flex-wrap:wrap}
nav button{background:none;border:1px solid transparent;color:var(--muted);padding:6px 14px;border-radius:8px;cursor:pointer;font:inherit}
nav button.active{background:var(--card);border-color:var(--line);color:var(--text);font-weight:600}
main{padding:18px 24px 40px;max-width:1280px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:26px;font-weight:700;margin-top:2px}
.card .s{color:var(--muted);font-size:12px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:18px}
.panel h2{font-size:15px;margin:0 0 10px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:18px}
.bar{display:grid;grid-template-columns:170px 1fr 70px;gap:10px;align-items:center;margin:6px 0}
.bar .lab{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{background:var(--track);border-radius:6px;height:14px;overflow:hidden}
.fill{height:100%;border-radius:6px;background:var(--info)}
.fill.ok{background:var(--ok)}.fill.block{background:var(--block)}.fill.warn{background:var(--warn)}.fill.bad{background:var(--bad)}
.bar .num{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
select,input[type=search]{font:inherit;padding:5px 8px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
button.btn{font:inherit;padding:5px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text);cursor:pointer}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
td.wrap{white-space:normal;word-break:break-word;max-width:520px;color:var(--muted)}
th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;position:sticky;top:0;background:var(--card)}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid currentColor}
.badge.ok{color:var(--ok)}.badge.block{color:var(--block)}.badge.warn{color:var(--warn)}.badge.bad{color:var(--bad)}.badge.info{color:var(--info)}
.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:8px 12px;border-radius:8px;margin-bottom:12px}
.empty{color:var(--muted);padding:14px 0}
code{font-family:ui-monospace,Consolas,monospace;font-size:12px}
</style>
</head>
<body>
<header>
  <h1>secure-mcp-suite</h1>
  <span class="sub">audit log and security report</span>
  <span class="sub" id="stamp"></span>
</header>
<nav id="tabs">
  <button type="button" data-tab="overview" class="active">Overview</button>
  <button type="button" data-tab="audit">Audit log</button>
  <button type="button" data-tab="security">Security report</button>
  <button type="button" data-tab="approvals">Approvals</button>
</nav>
<main>
  <div id="error" class="err" hidden></div>
  <section id="tab-overview"></section>
  <section id="tab-audit" hidden></section>
  <section id="tab-security" hidden></section>
  <section id="tab-approvals" hidden></section>
</main>
<script nonce="__NONCE__">
"use strict";
// Dhyan: data hamesha textContent se dikhta hai. HTML string se kabhi DOM nahi banta.
const OUTCOME_CLASS = {
  allowed: "ok", approved: "ok",
  blocked_by_guard: "block", denied_auth: "block", denied_scope: "block",
  rate_limited: "block", too_large: "block", rejected: "block",
  tool_error: "warn", http_error: "warn", approval_requested: "info", server_error: "bad"
};
const BLOCKED = new Set(["denied_auth", "denied_scope", "blocked_by_guard", "rate_limited", "too_large"]);
const APPROVAL = new Set(["approval_requested", "approved", "rejected"]);
const MAX_ROWS = 200;

let AUDIT = {records: [], summary: {}, exists: false};
let REPORT = null;
let timer = null;
const ui = {outcome: "", role: "", tool: "", q: "", onlyFail: false, rq: ""};

function el(tag, opts, kids) {
  const e = document.createElement(tag);
  if (opts) {
    if (opts.cls) e.className = opts.cls;
    if (opts.text !== undefined) e.textContent = String(opts.text);
    if (opts.title) e.title = String(opts.title);
    if (opts.type) e.type = opts.type;
    if (opts.value !== undefined) e.value = String(opts.value);
  }
  (kids || []).forEach(k => e.appendChild(typeof k === "string" ? document.createTextNode(k) : k));
  return e;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function num(n, d) { return (typeof n === "number" && isFinite(n)) ? n.toFixed(d === undefined ? 0 : d) : "-"; }
function badge(outcome) { return el("span", {cls: "badge " + (OUTCOME_CLASS[outcome] || "info"), text: outcome}); }
function card(k, v, s) {
  return el("div", {cls: "card"}, [el("div", {cls: "k", text: k}), el("div", {cls: "v", text: v}),
    el("div", {cls: "s", text: s || ""})]);
}
function panel(title, child) { return el("div", {cls: "panel"}, [el("h2", {text: title}), child]); }
function table(headers, rows) {
  const t = el("table"); const tr = el("tr");
  headers.forEach(h => tr.appendChild(el("th", {text: h})));
  t.appendChild(el("thead", null, [tr]));
  const tb = el("tbody");
  rows.forEach(r => {
    const row = el("tr");
    r.forEach(c => {
      const td = el("td");
      if (c instanceof Node) td.appendChild(c);
      else if (c && typeof c === "object" && "wrap" in c) { td.className = "wrap"; td.textContent = c.wrap; td.title = c.wrap; }
      else td.textContent = (c === null || c === undefined) ? "" : String(c);
      row.appendChild(td);
    });
    tb.appendChild(row);
  });
  t.appendChild(tb);
  return el("div", {cls: "scroll"}, [t]);
}
function bars(items, cls) {
  const wrap = el("div");
  if (!items.length) return el("div", {cls: "empty", text: "No data yet."});
  const max = Math.max(1, ...items.map(i => i.max !== undefined ? i.max : i.value));
  items.forEach(i => {
    const fill = el("div", {cls: "fill " + (i.cls || cls || "")});
    fill.style.width = Math.max(0, Math.min(100, (i.value / max) * 100)) + "%";
    wrap.appendChild(el("div", {cls: "bar"}, [
      el("div", {cls: "lab", text: i.label, title: i.label}),
      el("div", {cls: "track"}, [fill]),
      el("div", {cls: "num", text: i.note !== undefined ? i.note : String(i.value)})
    ]));
  });
  return wrap;
}
function countItems(obj) {
  return Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({label: k, value: v, cls: OUTCOME_CLASS[k] || ""}));
}
function detail(r) {
  const parts = [];
  if (r.arguments !== undefined) parts.push(JSON.stringify(r.arguments));
  if (r.error) parts.push("error: " + r.error);
  if (r.reason) parts.push("reason: " + r.reason);
  if (r.required_scope) parts.push("needs scope: " + r.required_scope);
  if (r.content_length) parts.push("content-length: " + r.content_length);
  const full = parts.join("  |  ");
  return {wrap: full.length > 160 ? full.slice(0, 160) + "..." : full, full: full};
}
function setWrapTitle(tableWrap, rows) { /* title already set in table() */ }

// ------------------------------------------------------------------ overview
function renderOverview() {
  const root = document.getElementById("tab-overview"); clear(root);
  const s = AUDIT.summary || {}; const o = s.outcomes || {};
  const cards = el("div", {cls: "cards"});
  cards.appendChild(card("Audit records", String(s.total || 0), AUDIT.exists ? "file: " + AUDIT.file : "audit file not found"));
  cards.appendChild(card("Allowed calls", String(o.allowed || 0), "tool calls that ran"));
  cards.appendChild(card("Blocked / denied", String(s.blocked || 0), "guard, auth, scope, limits"));
  cards.appendChild(card("Human decisions", (o.approved || 0) + " / " + (o.rejected || 0), "approved / rejected"));
  cards.appendChild(card("Avg latency", s.avg_ms === null || s.avg_ms === undefined ? "-" : num(s.avg_ms, 1) + " ms",
    "p50 " + num(s.p50_ms, 1) + " ms, p95 " + num(s.p95_ms, 1) + " ms"));
  if (REPORT && !REPORT.missing) {
    cards.appendChild(card("Attacks stopped", REPORT.attacks_stopped + " / " + REPORT.attacks_total, "attack suite"));
    cards.appendChild(card("False positives", (REPORT.benign_total - REPORT.benign_allowed) + " / " + REPORT.benign_total, "benign requests blocked"));
  }
  root.appendChild(cards);
  if (!AUDIT.exists) {
    root.appendChild(el("div", {cls: "empty", text: "audit.jsonl nahi mili. Servers par kuch requests bhejo (jaise python attack_suite.py) aur refresh karo."}));
    return;
  }
  const g = el("div", {cls: "grid2"});
  g.appendChild(panel("Outcomes", bars(countItems(o))));
  g.appendChild(panel("Requests by role", bars(countItems(s.roles))));
  g.appendChild(panel("Tool calls by tool", bars(countItems(s.tools))));
  root.appendChild(g);
}

// ------------------------------------------------------------------ audit
function fillSelect(sel, values, current) {
  clear(sel);
  sel.appendChild(el("option", {value: "", text: "all"}));
  values.forEach(v => sel.appendChild(el("option", {value: v, text: v})));
  sel.value = values.includes(current) ? current : "";
}
function renderAudit() {
  const root = document.getElementById("tab-audit"); clear(root);
  const recs = AUDIT.records || [];
  const uniq = k => Array.from(new Set(recs.map(r => String(r[k] === undefined || r[k] === null ? "-" : r[k])))).sort();

  const selOutcome = el("select"), selRole = el("select"), selTool = el("select");
  fillSelect(selOutcome, uniq("outcome"), ui.outcome);
  fillSelect(selRole, uniq("role"), ui.role);
  fillSelect(selTool, uniq("tool"), ui.tool);
  const search = el("input", {type: "search", value: ui.q}); search.placeholder = "search text";
  const auto = el("input", {type: "checkbox"}); auto.checked = timer !== null;
  const refresh = el("button", {cls: "btn", type: "button", text: "Refresh"});
  const count = el("span", {cls: "sub"});
  const holder = el("div");

  function draw() {
    ui.outcome = selOutcome.value; ui.role = selRole.value; ui.tool = selTool.value; ui.q = search.value;
    const q = ui.q.toLowerCase();
    const rows = recs.filter(r =>
      (!ui.outcome || String(r.outcome) === ui.outcome) &&
      (!ui.role || String(r.role) === ui.role) &&
      (!ui.tool || String(r.tool === undefined || r.tool === null ? "-" : r.tool) === ui.tool) &&
      (!q || JSON.stringify(r).toLowerCase().includes(q))
    ).reverse();
    count.textContent = "showing " + Math.min(rows.length, MAX_ROWS) + " of " + rows.length + " matching (" + recs.length + " loaded)";
    clear(holder);
    if (!rows.length) { holder.appendChild(el("div", {cls: "empty", text: "No matching records."})); return; }
    holder.appendChild(table(
      ["time (UTC)", "server", "role", "tool", "outcome", "status", "ms", "details"],
      rows.slice(0, MAX_ROWS).map(r => [
        typeof r.ts === "string" ? r.ts.slice(11, 23) : "", r.server, r.role, r.tool || "-",
        badge(String(r.outcome)), r.status, typeof r.duration_ms === "number" ? num(r.duration_ms, 1) : "", detail(r)
      ])));
  }
  [selOutcome, selRole, selTool].forEach(s => s.addEventListener("change", draw));
  search.addEventListener("input", draw);
  refresh.addEventListener("click", loadAll);
  auto.addEventListener("change", () => {
    if (auto.checked) { timer = setInterval(loadAll, 5000); } else { clearInterval(timer); timer = null; }
  });
  root.appendChild(el("div", {cls: "controls"}, [
    el("span", {text: "outcome"}), selOutcome, el("span", {text: "role"}), selRole,
    el("span", {text: "tool"}), selTool, search, refresh,
    el("label", null, [auto, " auto-refresh (5 s)"]), count
  ]));
  if (AUDIT.bad_lines) root.appendChild(el("div", {cls: "sub", text: AUDIT.bad_lines + " unreadable line(s) skipped."}));
  root.appendChild(holder);
  draw();
}

// ------------------------------------------------------------------ security report
function renderSecurity() {
  const root = document.getElementById("tab-security"); clear(root);
  if (!REPORT || REPORT.missing) {
    root.appendChild(el("div", {cls: "empty", text: "attack_report.json nahi mili. Pehle chalao: python attack_suite.py"}));
    return;
  }
  const cases = REPORT.cases || [];
  const attacks = cases.filter(c => c.category !== "Benign");
  const benign = cases.filter(c => c.category === "Benign");
  const cards = el("div", {cls: "cards"});
  cards.appendChild(card("Attacks stopped", REPORT.attacks_stopped + " / " + REPORT.attacks_total, "blocked or contained"));
  cards.appendChild(card("Benign allowed", REPORT.benign_allowed + " / " + REPORT.benign_total,
    "false positives: " + (REPORT.benign_total - REPORT.benign_allowed)));
  cards.appendChild(card("Audit cross-checks", REPORT.audit_checks_passed + " / " + REPORT.audit_checks_total, "denials and approvals logged"));
  root.appendChild(cards);

  const cats = {}; attacks.forEach(c => { (cats[c.category] = cats[c.category] || {p: 0, t: 0}); cats[c.category].t++; if (c.pass) cats[c.category].p++; });
  const catItems = Object.entries(cats).map(([k, v]) => ({label: k, value: v.p, max: v.t, note: v.p + " / " + v.t, cls: v.p === v.t ? "ok" : "bad"}));
  const layers = {}; attacks.forEach(c => { if (c.pass) layers[c.layer] = (layers[c.layer] || 0) + 1; });
  const layerItems = Object.entries(layers).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({label: k, value: v, cls: "block"}));
  const g = el("div", {cls: "grid2"});
  g.appendChild(panel("Stopped, by attack category", bars(catItems)));
  g.appendChild(panel("Which layer stopped the attack", bars(layerItems)));
  root.appendChild(g);

  const onlyFail = el("input", {type: "checkbox"}); onlyFail.checked = ui.onlyFail;
  const search = el("input", {type: "search", value: ui.rq}); search.placeholder = "search cases";
  const holder = el("div");
  function draw() {
    ui.onlyFail = onlyFail.checked; ui.rq = search.value;
    const q = ui.rq.toLowerCase();
    const rows = cases.filter(c => (!ui.onlyFail || !c.pass) && (!q || JSON.stringify(c).toLowerCase().includes(q)));
    clear(holder);
    holder.appendChild(table(["id", "category", "case", "expected", "outcome", "stopped by", "detail", "result"],
      rows.map(c => [c.id, c.category, c.name, c.expect, c.outcome, c.layer, {wrap: c.detail || ""},
        el("span", {cls: "badge " + (c.pass ? "ok" : "bad"), text: c.pass ? "PASS" : "FAIL"})])));
  }
  onlyFail.addEventListener("change", draw); search.addEventListener("input", draw);
  const box = el("div");
  box.appendChild(el("div", {cls: "controls"}, [el("label", null, [onlyFail, " only failures"]), search]));
  box.appendChild(holder);
  root.appendChild(panel("All cases (" + attacks.length + " attacks, " + benign.length + " benign controls)", box));
  draw();
}

// ------------------------------------------------------------------ approvals
function renderApprovals() {
  const root = document.getElementById("tab-approvals"); clear(root);
  const recs = (AUDIT.records || []).filter(r => APPROVAL.has(String(r.outcome))).reverse();
  const o = (AUDIT.summary || {}).outcomes || {};
  const cards = el("div", {cls: "cards"});
  cards.appendChild(card("Requested", String(o.approval_requested || 0), "agent asked for a write action"));
  cards.appendChild(card("Approved", String(o.approved || 0), "human said yes"));
  cards.appendChild(card("Rejected", String(o.rejected || 0), "human said no"));
  root.appendChild(cards);
  if (!recs.length) { root.appendChild(el("div", {cls: "empty", text: "No approval events yet."})); return; }
  root.appendChild(panel("Approval timeline (newest first)", table(
    ["time (UTC)", "who", "tool", "event", "details"],
    recs.slice(0, MAX_ROWS).map(r => [typeof r.ts === "string" ? r.ts.slice(11, 23) : "", r.role, r.tool || "-", badge(String(r.outcome)), detail(r)]))));
}

// ------------------------------------------------------------------ loading
function showError(msg) {
  const e = document.getElementById("error");
  if (msg) { e.textContent = msg; e.hidden = false; } else { e.hidden = true; }
}
function render() {
  renderOverview(); renderAudit(); renderSecurity(); renderApprovals();
  document.getElementById("stamp").textContent = "last refresh " + new Date().toLocaleTimeString();
}
async function getJSON(url) {
  const r = await fetch(url, {cache: "no-store"});
  if (!r.ok) throw new Error(url + " -> HTTP " + r.status);
  return r.json();
}
async function loadAll() {
  showError("");
  try { AUDIT = await getJSON("/api/audit"); } catch (e) { showError("Audit data load nahi hua: " + e.message); }
  try { REPORT = await getJSON("/api/report"); } catch (e) { showError("Report load nahi hui: " + e.message); }
  render();
}
document.getElementById("tabs").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-tab]");
  if (!b) return;
  document.querySelectorAll("#tabs button").forEach(x => x.classList.toggle("active", x === b));
  ["overview", "audit", "security", "approvals"].forEach(t => { document.getElementById("tab-" + t).hidden = (t !== b.dataset.tab); });
});
loadAll();
</script>
</body>
</html>
"""


async def index(request):
    nonce = secrets.token_urlsafe(16)
    csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
           "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
           "frame-ancestors 'none'")
    headers = {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    return HTMLResponse(PAGE.replace("__NONCE__", nonce), headers=headers)


app = Starlette(routes=[
    Route("/", index, methods=["GET"]),
    Route("/api/audit", api_audit, methods=["GET"]),
    Route("/api/report", api_report, methods=["GET"]),
])


class HostGuard:
    """Sirf localhost ke Host header allow karta hai (DNS rebinding se bachne ke liye)."""

    def __init__(self, inner, port):
        self.inner = inner
        self.allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            host = dict(scope["headers"]).get(b"host", b"").decode().lower()
            if host not in self.allowed:
                body = b'{"error": "forbidden host"}'
                await send({"type": "http.response.start", "status": 403,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.inner(scope, receive, send)


if __name__ == "__main__":
    print(f"Dashboard: http://127.0.0.1:{PORT}   (band karne ke liye Ctrl + C)")
    uvicorn.run(HostGuard(app, PORT), host="127.0.0.1", port=PORT, log_level="warning")