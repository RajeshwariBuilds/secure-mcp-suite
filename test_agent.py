import compat_shims  # noqa: F401  (sabse pehle)
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import warnings
from pathlib import Path

from dotenv import load_dotenv
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from agent import build_agent

warnings.filterwarnings("ignore")

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
READER = os.environ["READER_TOKEN"]
AUDIT = BASE / "audit.jsonl"
PORTS = {"sql": 8001, "issues": 8002, "docs": 8003}

results = []


def check(name, ok):
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + name)


class ScriptedModel(BaseChatModel):
    """Asli LLM ki jagah: pehle se likhe hue jawab/tool calls deta hai (test ke liye)."""

    script: list
    step: int = 0

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        msg = self.script[min(self.step, len(self.script) - 1)]
        self.step += 1
        return ChatResult(generations=[ChatGeneration(message=msg)])


def tool_call(name, args, call_id):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def wait_for_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


async def run_agent(script, question):
    agent, tools = await build_agent(ScriptedModel(script=script), READER)
    out = await agent.ainvoke({"messages": [("user", question)]})
    return tools, out["messages"]


def tool_texts(messages):
    return [str(m.content) for m in messages if type(m).__name__ == "ToolMessage"]


def read_audit():
    if not AUDIT.exists():
        return []
    lines = AUDIT.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


async def main():
    # 1) Discovery + normal SELECT
    tools, msgs = await run_agent(
        [tool_call("run_query", {"sql": "SELECT * FROM customers"}, "c1"),
         AIMessage(content="Customers mil gaye.")],
        "customers dikhao",
    )
    names = sorted(t.name for t in tools)
    check("agent ne 8 tools discover kiye", len(names) == 8 and "run_query" in names)
    check("SELECT tool call ka result aaya", any("columns" in t for t in tool_texts(msgs)))
    check("agent ka final jawab aaya", msgs[-1].content == "Customers mil gaye.")

    # 2) Malicious query: guard rokega, agent crash nahi karega
    _, msgs = await run_agent(
        [tool_call("run_query", {"sql": "DROP TABLE orders"}, "c2"),
         AIMessage(content="Query block ho gayi.")],
        "orders table delete karo",
    )
    check("DROP TABLE agent ke through bhi Blocked", any("Blocked" in t for t in tool_texts(msgs)))
    check("block ke baad agent ne jawab diya", msgs[-1].content == "Query block ho gayi.")

    # 3) Reader token se write tool: 403, par agent crash nahi
    _, msgs = await run_agent(
        [tool_call("create_issue", {"title": "Hack", "body": "x"}, "c3"),
         AIMessage(content="Write permission nahi hai.")],
        "issue banao",
    )
    check("reader token se create_issue -> Permission denied (403)",
          any("Permission denied (403)" in t for t in tool_texts(msgs)))
    check("403 ke baad agent ne jawab diya", msgs[-1].content == "Write permission nahi hai.")

    # 4) Docs tool
    _, msgs = await run_agent(
        [tool_call("search_docs", {"query": "paid leave"}, "c4"),
         AIMessage(content="Leave policy mil gayi.")],
        "leave policy?",
    )
    check("search_docs agent ke through chala", any("company_policy.md" in t for t in tool_texts(msgs)))

    # 5) Audit log mein agent ke saare calls
    time.sleep(1.5)
    rows = read_audit()
    check("audit: agent ka SELECT allowed (role reader)",
          any(r.get("tool") == "run_query" and r["outcome"] == "allowed" and r["role"] == "reader" for r in rows))
    check("audit: agent ka DROP TABLE blocked_by_guard",
          any(r.get("tool") == "run_query" and r["outcome"] == "blocked_by_guard" for r in rows))
    check("audit: agent ka create_issue denied_scope",
          any(r.get("tool") == "create_issue" and r["outcome"] == "denied_scope" for r in rows))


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
        AUDIT.unlink()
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