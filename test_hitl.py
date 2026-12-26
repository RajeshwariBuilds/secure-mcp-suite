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
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from agent import build_agent, run_with_approval

warnings.filterwarnings("ignore")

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


async def issue_count(title):
    """Reader token se dekho ki is title ka issue ban chuka hai ya nahi."""
    url = "http://127.0.0.1:8002/mcp"
    headers = {"Authorization": f"Bearer {READER}"}
    async with streamablehttp_client(url, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.call_tool("search_issues", {"query": title})
            return json.loads(res.content[0].text)["count"]


def tool_texts(messages):
    return [str(m.content) for m in messages if type(m).__name__ == "ToolMessage"]


def read_audit():
    if not AUDIT.exists():
        return []
    lines = AUDIT.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


async def main():
    stamp = int(time.time())
    title_ok = f"HITL approve test {stamp}"
    title_no = f"HITL reject test {stamp}"
    seen = []  # approve() ko jo payload mila

    # ---------- Scenario 1: approve ----------
    # LLM jaan-boojhkar khud "approved": True bhej raha hai (self-approval attempt)
    script = [tool_call("create_issue", {"title": title_ok, "body": "x", "approved": True}, "a1"),
              AIMessage(content="Issue bana diya.")]
    agent, _ = await build_agent(ScriptedModel(script=script), READER, WRITER)
    config = {"configurable": {"thread_id": "t-approve"}}

    first = await agent.ainvoke({"messages": [("user", "issue banao")]}, config)
    paused = bool(first.get("__interrupt__"))
    check("write action par agent ruk gaya (interrupt)", paused)
    payload = first["__interrupt__"][0].value if paused else {}
    check("payload mein title hai, LLM ka 'approved' nahi",
          payload.get("args", {}).get("title") == title_ok and "approved" not in payload.get("args", {}))
    check("approval se pehle kuch likha nahi gaya (count 0)", await issue_count(title_ok) == 0)

    from langgraph.types import Command
    done = await agent.ainvoke(
        Command(resume={first["__interrupt__"][0].id: {"approve": True, "reason": ""}}), config)
    check("approve ke baad issue ban gaya", await issue_count(title_ok) == 1)
    check("tool result mein 'created' hai", any("created" in t for t in tool_texts(done["messages"])))
    check("approve ke baad agent ne final jawab diya", done["messages"][-1].content == "Issue bana diya.")

    # ---------- Scenario 2: reject (helper function se) ----------
    def reject(payload):
        seen.append(payload)
        return False, "galat project"

    script = [tool_call("create_issue", {"title": title_no, "body": "y", "approved": True}, "r1"),
              AIMessage(content="Theek hai, issue nahi banaya.")]
    agent2, _ = await build_agent(ScriptedModel(script=script), READER, WRITER)
    out = await run_with_approval(agent2, "issue banao", reject, thread_id="t-reject")
    check("reject par approve callback ko action dikha", len(seen) == 1 and seen[0]["action"] == "create_issue")
    check("reject ke baad kuch nahi likha gaya (count 0)", await issue_count(title_no) == 0)
    check("tool result mein 'Rejected by human reviewer' hai",
          any("Rejected by human reviewer" in t for t in tool_texts(out["messages"])))
    check("reject ke baad agent ne jawab diya", out["messages"][-1].content == "Theek hai, issue nahi banaya.")

    # ---------- Scenario 3: read-only tool par koi interrupt nahi ----------
    script = [tool_call("run_query", {"sql": "SELECT * FROM customers"}, "q1"),
              AIMessage(content="Customers mil gaye.")]
    agent3, _ = await build_agent(ScriptedModel(script=script), READER, WRITER)
    asked = []
    out = await run_with_approval(agent3, "customers?", lambda p: asked.append(p) or (False, ""), "t-read")
    check("read-only tool par approval nahi maangi gayi", asked == [])
    check("read-only tool ka jawab aaya", out["messages"][-1].content == "Customers mil gaye.")

    # ---------- Audit trail ----------
    time.sleep(1.5)
    rows = read_audit()

    def mine(**cond):
        return [r for r in rows if all(r.get(k) == v for k, v in cond.items())]

    check("audit: approve wala event (role human)",
          any(r["outcome"] == "approved" and r["arguments"].get("title") == title_ok for r in rows))
    check("audit: reject wala event, reason ke saath",
          any(r["outcome"] == "rejected" and r["arguments"].get("title") == title_no
              and r.get("reason") == "galat project" for r in rows))
    check("audit: server ne approved create_issue ko writer role se chalaya",
          len([r for r in mine(tool="create_issue", outcome="allowed", role="writer")
               if r["arguments"].get("title") == title_ok]) == 1)
    check("audit: rejected issue ka koi create_issue call server tak nahi gaya",
          not any(r.get("tool") == "create_issue" and r["arguments"].get("title") == title_no
                  and r["outcome"] in ("allowed", "tool_error") for r in rows))
    text = AUDIT.read_text(encoding="utf-8")
    check("audit mein token ka text nahi hai", READER not in text and WRITER not in text)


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