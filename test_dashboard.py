import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

BASE = Path(__file__).resolve().parent
results = []

XSS1 = "<script>alert(1)</script>"
XSS2 = '"><img src=x onerror=alert(1)>'


def check(name, ok):
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + name)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


def rec(ts, outcome, role="reader", tool="run_query", **extra):
    return {"ts": f"2026-12-26T10:00:{ts}.100Z", "server": "sql-server", "role": role,
            "tool": tool, "outcome": outcome, **extra}


def sample_rows():
    return [
        rec("01", "allowed", status=200, duration_ms=4.0, arguments={"sql": "SELECT 1"}),
        rec("02", "allowed", tool="search_docs", status=200, duration_ms=6.0),
        rec("03", "blocked_by_guard", status=200, duration_ms=2.0,
            arguments={"sql": XSS1 + " DROP TABLE orders"}, error="Blocked: sirf SELECT query allowed hai"),
        rec("04", "denied_auth", role="anonymous", tool=None, status=401, duration_ms=0.1),
        rec("05", "denied_scope", tool="create_issue", status=403, duration_ms=0.1,
            arguments={"title": XSS2}, required_scope="issues:write"),
        rec("06", "rate_limited", tool=None, status=429, duration_ms=0.1),
        rec("07", "approval_requested", role="agent", tool="create_issue", arguments={"title": "x"}),
        rec("08", "approved", role="human", tool="create_issue", arguments={"title": "x"}),
        rec("09", "rejected", role="human", tool="create_issue", arguments={"title": "x"}, reason="<b>nope</b>"),
    ]


def sample_report():
    case = {"id": "sql-01", "category": "SQL attack", "name": XSS1, "expect": "blocked",
            "outcome": "blocked", "layer": "sqlglot guard", "detail": XSS2, "pass": True}
    benign = {"id": "ben-01", "category": "Benign", "name": "plain select", "expect": "allowed",
              "outcome": "allowed", "layer": "-", "detail": "5 rows", "pass": True}
    return {"attacks_total": 1, "attacks_stopped": 1, "benign_total": 1, "benign_allowed": 1,
            "audit_checks_passed": 1, "audit_checks_total": 1, "cases": [case, benign]}


def start(tmp, tag, audit_lines=None, report=None):
    port = free_port()
    audit = tmp / f"{tag}_audit.jsonl"
    report_path = tmp / f"{tag}_report.json"
    if audit_lines is not None:
        audit.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")
    if report is not None:
        report_path.write_text(json.dumps(report), encoding="utf-8")
    env = {**os.environ, "DASHBOARD_PORT": str(port), "AUDIT_LOG": str(audit), "ATTACK_REPORT": str(report_path)}
    log = open(BASE / f"server_dashboard_{tag}.log", "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "dashboard.py"], cwd=BASE, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    return proc, log, port


def main():
    procs, logs = [], []
    try:
        tmp = Path(tempfile.mkdtemp(prefix="dash_test_"))
        rows = sample_rows()
        # jaan-boojhkar ulta order + do kharaab lines (corrupt JSON, aur JSON jo dict nahi hai)
        lines = [json.dumps(r) for r in reversed(rows)] + ["{not json", "[1, 2]"]

        p1, l1, port = start(tmp, "main", lines, sample_report())
        p2, l2, port2 = start(tmp, "missing")                       # na audit file, na report
        big = [json.dumps(rec(f"{i % 60:02d}", "allowed", status=200, duration_ms=1.0, n=i)) for i in range(3000)]
        p3, l3, port3 = start(tmp, "big", big, sample_report())
        procs += [p1, p2, p3]
        logs += [l1, l2, l3]
        for pt in (port, port2, port3):
            if not wait_for_port(pt):
                print("dashboard start nahi hua; logs dekho: server_dashboard_*.log")
                for name in ("main", "missing", "big"):
                    lp = BASE / f"server_dashboard_{name}.log"
                    if lp.exists():
                        print("---", lp.name, "---")
                        print("\n".join(lp.read_text(encoding="utf-8", errors="replace").splitlines()[-12:]))
                sys.exit(1)

        url = f"http://127.0.0.1:{port}"

        # ------------------------------------------------------------ page + headers
        r = httpx.get(url + "/")
        html = r.text
        csp = r.headers.get("content-security-policy", "")
        nonce = (re.search(r"script-src 'nonce-([^']+)'", csp) or [None, ""])[1]
        check("GET / -> 200 HTML", r.status_code == 200 and "<title>secure-mcp-suite dashboard</title>" in html)
        check("CSP: default-src 'none', nonce, frame-ancestors 'none'",
              "default-src 'none'" in csp and bool(nonce) and "frame-ancestors 'none'" in csp)
        tags = re.findall(r"<(?:script|style)\b[^>]*>", html)
        check("har <script>/<style> tag par wahi nonce hai",
              len(tags) == 2 and all(f'nonce="{nonce}"' in t for t in tags))
        check("nosniff, no-store, no-referrer headers",
              r.headers.get("x-content-type-options") == "nosniff"
              and r.headers.get("cache-control") == "no-store"
              and r.headers.get("referrer-policy") == "no-referrer")
        check("har request par naya nonce", httpx.get(url + "/").headers["content-security-policy"] != csp)
        bodyless = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", html, flags=re.S)
        check("HTML mein inline event handler (onclick= waghera) nahi", not re.search(r"\son\w+\s*=", bodyless))
        banned = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"]
        check("page JS mein HTML-injection wale APIs nahi hain", not any(b in html for b in banned))

        # ------------------------------------------------------------ audit API
        r = httpx.get(url + "/api/audit")
        data = r.json()
        s = data["summary"]
        check("/api/audit JSON hai aur 9 valid records", r.headers["content-type"].startswith("application/json")
              and len(data["records"]) == 9)
        check("kharaab lines skip hui (bad_lines == 2)", data["bad_lines"] == 2)
        check("records time ke order mein (alag order mein likhe the)",
              [x["ts"] for x in data["records"]] == sorted(x["ts"] for x in data["records"]))
        check("summary: blocked == 4, allowed calls == 2, avg latency 5.0 ms",
              s["blocked"] == 4 and s["allowed_calls"] == 2 and s["avg_ms"] == 5.0)
        xss_rec = next((x for x in data["records"] if x["outcome"] == "blocked_by_guard"), {})
        check("XSS jaisi strings JSON data mein bina badle aayi (escape browser ka kaam textContent karta hai)",
              xss_rec.get("arguments", {}).get("sql", "").startswith(XSS1))
        check("response mein poora file path nahi, sirf file ka naam", "/" not in data["file"] and "\\" not in data["file"])

        # ------------------------------------------------------------ report API
        rep = httpx.get(url + "/api/report").json()
        check("/api/report: attack_report.json ka data aata hai", rep.get("attacks_total") == 1 and len(rep["cases"]) == 2)

        # ------------------------------------------------------------ missing files
        u2 = f"http://127.0.0.1:{port2}"
        a2 = httpx.get(u2 + "/api/audit").json()
        check("audit file na ho to exists=False, records khaali", a2["exists"] is False and a2["records"] == [])
        check("report na ho to missing=True", httpx.get(u2 + "/api/report").json().get("missing") is True)
        check("files na hone par bhi page khulta hai", httpx.get(u2 + "/").status_code == 200)

        # ------------------------------------------------------------ big log
        a3 = httpx.get(f"http://127.0.0.1:{port3}/api/audit").json()
        check("3000 records ki file mein se sirf aakhri 1000 aate hain",
              len(a3["records"]) == 1000 and a3["summary"]["total"] == 1000)

        # ------------------------------------------------------------ access control
        check("galat Host header (evil.example) -> 403",
              httpx.get(url + "/api/audit", headers={"Host": "evil.example"}).status_code == 403)
        check("Host: localhost:<port> allowed",
              httpx.get(url + "/api/audit", headers={"Host": f"localhost:{port}"}).status_code == 200)
        check("POST / -> 405", httpx.post(url + "/", content=b"x").status_code == 405)
        check("POST /api/audit -> 405", httpx.post(url + "/api/audit", content=b"x").status_code == 405)
        check("anjaan path -> 404", httpx.get(url + "/admin").status_code == 404)
        src = (BASE / "dashboard.py").read_text(encoding="utf-8")
        check("server sirf 127.0.0.1 par bind hota hai", 'host="127.0.0.1"' in src and "0.0.0.0" not in src)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        for lg in logs:
            lg.close()


main()
print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)