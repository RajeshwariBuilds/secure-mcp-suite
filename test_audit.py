import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
READER = os.environ["READER_TOKEN"]
WRITER = os.environ["WRITER_TOKEN"]
AUDIT = BASE / "audit.jsonl"
PORTS = {"sql": 8001, "issues": 8002, "docs": 8003}

results = []


def check(name, ok):
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + name)


def wait_for_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


def rpc_call(tool):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {}}}


async def mcp_call(port, token, tool, args=None):
    url = f"http://127.0.0.1:{port}/mcp"
    headers = {"Authorization": f"Bearer {token}"}
    async with streamablehttp_client(url, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args or {})
            return result.content[0].text


def post(port, token, json_body):
    headers = {"Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(f"http://127.0.0.1:{port}/mcp", headers=headers,
                      json=json_body, timeout=10)


def read_audit():
    if not AUDIT.exists():
        return []
    lines = AUDIT.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def find(**conds):
    return [r for r in read_audit() if all(r.get(k) == v for k, v in conds.items())]


async def main():
    # Alag-alag tarah ki requests bhejo
    await mcp_call(8001, READER, "run_query", {"sql": "SELECT * FROM customers"})
    await mcp_call(8001, READER, "run_query", {"sql": "DROP TABLE orders"})
    post(8002, READER, rpc_call("create_issue"))
    post(8001, None, rpc_call("list_tables"))
    await mcp_call(8002, WRITER, "create_issue", {"title": "Audit test", "body": "x"})
    time.sleep(1.5)  # server ko log likhne ka time do

    rows = read_audit()
    check("audit.jsonl mein records bane", len(rows) >= 5)

    r = find(tool="run_query", outcome="allowed")
    check("SELECT -> allowed, role reader, status 200",
          len(r) == 1 and r[0]["role"] == "reader" and r[0]["status"] == 200)
    check("allowed record mein SQL argument dikhta hai",
          len(r) == 1 and "SELECT * FROM customers" in json.dumps(r[0].get("arguments")))

    r = find(tool="run_query", outcome="blocked_by_guard")
    check("DROP TABLE -> blocked_by_guard",
          len(r) == 1 and r[0]["error"].startswith("Blocked"))

    r = find(tool="create_issue", outcome="denied_scope")
    check("reader create_issue -> denied_scope (403)",
          len(r) == 1 and r[0]["status"] == 403 and r[0]["required_scope"] == "issues:write")

    r = find(outcome="denied_auth")
    check("token ke bina -> denied_auth, role anonymous",
          len(r) == 1 and r[0]["role"] == "anonymous" and r[0]["status"] == 401)

    r = find(tool="create_issue", outcome="allowed")
    check("writer create_issue -> allowed, role writer",
          len(r) == 1 and r[0]["role"] == "writer")

    required = {"ts", "id", "server", "role", "outcome", "duration_ms"}
    check("har record mein zaroori fields hain", all(required <= set(x) for x in rows))
    check("duration_ms number hai",
          all(isinstance(x["duration_ms"], (int, float)) for x in rows))

    text = AUDIT.read_text(encoding="utf-8")
    check("audit log mein token ka text nahi hai", READER not in text and WRITER not in text)


def show_log(name, lines=15):
    path = BASE / f"server_{name}.log"
    if path.exists():
        tail = path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
        print(f"--- server_{name}.log (aakhri lines) ---")
        print("\n".join(tail))


procs = []
logs = []
try:
    if AUDIT.exists():
        AUDIT.unlink()  # saaf slate se shuru
    for name, port in PORTS.items():
        log = open(BASE / f"server_{name}.log", "w", encoding="utf-8")
        logs.append(log)
        p = subprocess.Popen([sys.executable, "run_http.py", name],
                             cwd=BASE, stdout=log, stderr=subprocess.STDOUT)
        procs.append(p)
    for name, port in PORTS.items():
        if not wait_for_port(port):
            print(f"{name} server start nahi hua")
            show_log(name)
            sys.exit(1)
    asyncio.run(main())
except BaseException:
    for name in PORTS:
        show_log(name)
    raise
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except Exception:
            p.kill()
    for log in logs:
        log.close()

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)