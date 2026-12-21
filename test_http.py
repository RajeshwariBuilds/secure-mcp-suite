import asyncio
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

ENV_PATH = Path(__file__).resolve().parent / ".env"
print("env file:", ENV_PATH, "| exists:", ENV_PATH.exists())
load_dotenv(ENV_PATH)
READER = os.environ["READER_TOKEN"]
WRITER = os.environ["WRITER_TOKEN"]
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


def post(port, token, json_body=None, content=None):
    headers = {"Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(f"http://127.0.0.1:{port}/mcp", headers=headers,
                      json=json_body, content=content, timeout=10)


async def main():
    # --- Authentication ---
    check("token ke bina -> 401", post(8001, None, rpc_call("list_tables")).status_code == 401)
    check("galat token -> 401", post(8001, "galat-token", rpc_call("list_tables")).status_code == 401)

    # --- Authorization (scopes) ---
    r = post(8002, READER, rpc_call("create_issue"))
    check("reader token create_issue -> 403", r.status_code == 403)
    r = post(8001, READER, rpc_call("tool_jo_nahi_hai"))
    check("unknown tool -> 403 (default deny)", r.status_code == 403)
    r = post(8001, READER, [rpc_call("list_tables"), rpc_call("create_issue")])
    check("batch mein chhupa write tool -> 403", r.status_code == 403)

    # --- Allowed paths via real MCP client ---
    out = await mcp_call(8001, READER, "list_tables")
    check("reader sql list_tables chalta hai", "customers" in out)
    out = await mcp_call(8003, READER, "search_docs", {"query": "paid leave"})
    check("reader docs search chalta hai", "company_policy.md" in out)
    out = await mcp_call(8002, WRITER, "create_issue",
                         {"title": "Remote test", "body": "HTTP se aaya"})
    check("writer create_issue chalta hai (preview)", "approval_required" in out)

    # --- Body size limit ---
    try:
        r = post(8001, READER, content=b"x" * 200_000)
        check("200 KB body -> 413", r.status_code == 413)
    except httpx.TimeoutException:
        check("200 KB body -> 413 (server ne jawab nahi diya, timeout)", False)
    except httpx.TransportError as e:
        # server ne badi request par connection hi kaat diya: ye bhi blocked hai
        check(f"200 KB body -> connection server ne band kiya ({type(e).__name__})", True)

    # --- Rate limit ---
    codes = [post(8003, READER, rpc_call("list_docs")).status_code for _ in range(80)]
    check("rate limit -> 429 aata hai", 429 in codes)


BASE = Path(__file__).resolve().parent
procs = []
logs = []


def show_log(name, lines=15):
    path = BASE / f"server_{name}.log"
    if path.exists():
        tail = path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
        print(f"--- server_{name}.log (aakhri lines) ---")
        print("\n".join(tail))


try:
    for name, port in PORTS.items():
        # Server ke logs file mein jaate hain (pipe mein nahi), warna pipe bharne par server ruk jaata hai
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