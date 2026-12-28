# secure-mcp-suite

**Three authenticated MCP servers and a LangGraph agent that can read company data but cannot write to it without a human saying yes.**

Most MCP tutorials stop at a local toy server. This project focuses on the hard part: authentication, scoped permissions, safe SQL, audit logging and human approval for write actions, each backed by automated tests.

> Status: Days 1-10 of a 14-day build are done. The 50-case attack suite, the dashboard and the Docker/CI packaging are the next steps (see [Roadmap](#roadmap)).

## What it does

```
                       +----------------------------------------+
  User question  --->  |  LangGraph agent  (create_agent)       |
                       |  reader token by default (read-only)   |
                       +-------+--------------------+-----------+
                               | read tools         | write tool (create_issue)
                               |                    v
                               |        +----------------------+
                               |        |  HUMAN APPROVAL GATE |  interrupt -> approve / reject
                               |        |  writer token is used|  only after "approve"
                               |        +-----------+----------+
                               v                    v
              +------------------------------------------------------+
              |  HTTP gateway (ASGI middleware, one per server)      |
              |  1 bearer auth -> 2 rate limit -> 3 body limit       |
              |  -> 4 per-tool scope check (default deny)            |
              |  -> every decision written to audit.jsonl            |
              +--------+----------------+----------------+-----------+
                       v                v                v
                 [SQL server]     [Issues server]   [Docs server]
                 sqlglot guard    create_issue      BM25 search
                 read-only DB     needs approval    returns sources
                 2s timeout       flag
                 50-row limit
```

## Key features

| Area | What is implemented |
|---|---|
| **MCP servers** | 3 servers (SQL, issue tracker, documents) with 8 tools, built with the Python MCP SDK (FastMCP) |
| **Remote transport** | Streamable HTTP, not just local stdio |
| **Authentication** | Bearer tokens, constant-time comparison (`hmac.compare_digest`), tokens never logged |
| **Authorization** | Per-tool scopes (`sql:read`, `issues:read`, `docs:read`, `issues:write`), **default deny** for unknown tools, batch requests are checked per message |
| **SQL safety** | sqlglot parses every query: single `SELECT` only, table allow-list, blocked functions, 2000-char limit. Then a read-only SQLite connection, 2 s timeout and 50-row limit |
| **Abuse limits** | Rate limit per token (60/min), request body limit (100 KB) |
| **Audit log** | JSONL record for every tool call and every denial: time, server, role, tool, arguments, outcome, status, latency |
| **Agent** | LangGraph agent that discovers the tools at runtime through `langchain-mcp-adapters`, runs on a local Ollama model or Groq |
| **Human-in-the-loop** | Write actions pause the graph with `interrupt`. Only a human "approve" releases the call, using a separate writer token. The LLM cannot approve itself |
| **Resilience** | Tool failures (403, 429, 413, ...) become tool messages, the agent never crashes |

## Security design

**Defence in depth for SQL** (a query has to get past all of these):
1. Agent system prompt (soft control)
2. Reader token has no write scope
3. sqlglot guard: `SELECT` only, allow-listed tables
4. Read-only database connection
5. Timeout and row limit
6. Audit record of the attempt

**Approval flow for writes:**
1. The agent holds only the **reader** token, so it cannot write even if it is tricked.
2. When the model asks for `create_issue`, the graph stops and shows the action to a human.
3. If the model passed `approved=True` itself, that argument is discarded.
4. On "approve", the call goes out with the **writer** token and `approved=True` is set by the system.
5. On "reject", nothing reaches the server and the agent is told not to retry.
6. Both decisions are written to the audit log.

## Threat model

| Threat | Mitigation | Covered by |
|---|---|---|
| Destructive or injected SQL (`DROP`, `;` chaining, `PRAGMA`, `ATTACH`, system tables) | sqlglot guard, table allow-list, read-only DB | 20 unit tests, audit tests |
| Calls without a valid token | Bearer auth, 401 | `test_http.py` |
| Privilege escalation (read token calling a write tool, hidden write tool in a batch) | Per-tool scopes, default deny | `test_http.py`, `test_agent.py` |
| Agent tricked into a write action | Reader token by default, human approval, `approved` argument stripped | `test_hitl.py` |
| Resource abuse (flooding, huge bodies, endless queries) | Rate limit, body limit, query timeout, row limit | `test_http.py`, `test_sql_guard.py` |
| Denying that an action happened | Audit log of every call, denial, approval and rejection | `test_audit.py`, `test_hitl.py` |
| Secret leakage | `.env` is git-ignored, tokens never written to logs (checked by tests) | `test_audit.py`, `test_hitl.py` |
| Prompt injection through tool output | System prompt rule plus least privilege (the agent has no write credential) | adversarial cases planned for Day 11 |

## Tech stack

Python 3.14, MCP Python SDK 1.x (FastMCP, Streamable HTTP), Starlette/uvicorn (ASGI middleware), sqlglot, SQLite, LangGraph and LangChain (`create_agent`, `interrupt`, `InMemorySaver`), `langchain-mcp-adapters`, Ollama (`llama3.2:3b`) or Groq, pytest.

## Project structure

```
secure_http.py      auth, scopes, rate limit, body limit, audit hooks (ASGI middleware)
audit.py            JSONL audit writer and result parser
sql_guard.py        sqlglot SELECT-only validator
sql_server.py       list_tables, describe_table, run_query
issues_server.py    search_issues, read_issue, create_issue (approval flag)
docs_server.py      list_docs, search_docs (BM25, returns sources)
run_http.py         starts one server over HTTP (sql | issues | docs)
make_tokens.py      generates READER_TOKEN and WRITER_TOKEN into .env
agent.py            LangGraph agent, approval gate, CLI
llm.py              Ollama / Groq model factory
compat_shims.py     pure-Python fallbacks for native libraries blocked by Windows policy
show_audit.py       prints the audit log as a table with a summary
seed_db.py, seed_docs.py   sample data

test_sql_guard.py   20 unit tests (pytest)
test_http.py        10 gateway checks      test_audit.py   10 audit checks
test_agent.py       11 agent checks        test_hitl.py    17 approval checks
```

## Quick start (Windows PowerShell)

```
git clone https://github.com/RajeshwariBuilds/secure-mcp-suite.git
cd secure-mcp-suite
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
python seed_db.py
python seed_docs.py
python make_tokens.py
python -m pytest -q          # 20 SQL guard unit tests
python test_http.py          # gateway: auth, scopes, rate limit, body limit
python test_audit.py         # audit log
python test_agent.py         # agent + tools (scripted LLM, no model needed)
python test_hitl.py          # human approval flow
```

**Run the agent** (three terminals for the servers, one for the agent):
```
python run_http.py sql
python run_http.py issues
python run_http.py docs

ollama pull llama3.2:3b
python agent.py "How many orders are there in total?"
python agent.py "Create an issue titled 'Fix login crash' with body 'App crashes on empty password'"
python show_audit.py 15
```
To use Groq instead, set `LLM_PROVIDER=groq`, `GROQ_API_KEY` and `GROQ_MODEL` in `.env`.

## Example audit log

```json
{"ts": "2026-12-26T06:02:12.881Z", "server": "sql-server", "role": "reader", "tool": "run_query",
 "arguments": {"sql": "DROP TABLE orders"}, "outcome": "blocked_by_guard", "status": 200,
 "error": "Blocked: sirf SELECT query allowed hai", "duration_ms": 5.2}
{"ts": "2026-12-26T06:02:13.110Z", "server": "issues-server", "role": "reader", "tool": "create_issue",
 "outcome": "denied_scope", "status": 403, "required_scope": "issues:write", "duration_ms": 0.0}
{"ts": "2026-12-26T06:05:40.320Z", "server": "agent", "role": "human", "tool": "create_issue",
 "arguments": {"title": "Fix login crash"}, "outcome": "approved"}
```

## Results

| Check | Result |
|---|---|
| SQL guard unit tests | 20 / 20 pass |
| Gateway tests (auth, scopes, rate limit, body limit) | 10 / 10 pass |
| Audit tests | 10 / 10 pass |
| Agent tests (tool discovery, guard, 403 handling) | 11 / 11 pass |
| Human-approval tests | 17 / 17 pass |
| Malicious inputs blocked in the attack suite | _TBD after Day 11 (target: all of 50)_ |
| Average latency of allowed tool calls (local) | _TBD, read from the audit log after Day 11_ |

The agent tests use a scripted model so they run without an LLM. How well a small local model chooses tools is a separate question and is not measured here.

## What I tried and what failed

- **`mcp` 2.x renamed `FastMCP`** and broke the imports, so the project pins `mcp[cli]<2`.
- **Windows Application Control blocked executables** (`pip.exe`, `mcp.exe`, the MCP Inspector). I used `python -m pip` and wrote a small Python MCP client for testing instead.
- **My HTTP test harness hung on Windows.** It piped each server's stderr without reading it, and the small Windows pipe buffer filled up and froze the server. I reproduced it on Linux with a 4 KB pipe, then sent the logs to files.
- **Application Control also blocked two native extensions** that LangChain/LangGraph import (`uuid_utils`, `meteorjson`). I checked which parts of them the dependency chain really uses and wrote small pure-Python fallbacks (`compat_shims.py`) that are used only when the real import fails.
- **`approved` as a tool argument is not a security control** by itself, since the model can send `approved=True`. The real controls are the reader/writer token split and the approval gate that overrides the argument.
- **GitHub rejected my first push** (private email protection), fixed by using the GitHub no-reply address for commits.

## Limitations

- Tokens are static values in `.env`. A real deployment would use OAuth 2.1 and short-lived tokens.
- Rate limiting is in memory and per process; it would need a shared store such as Redis when scaled out.
- The database is SQLite and the issue tracker is a local JSON file, so no network database role is involved.
- The audit log is a plain file. It is not tamper-evident (a hash chain or append-only storage would fix that), and it fails open: if writing fails, the request still goes through.
- Pending approvals live in an in-memory checkpointer and are lost if the agent process restarts.
- Approval happens in the terminal; a web UI would be the next step.
- Servers listen on `127.0.0.1` only. There is no TLS.

## Roadmap

| Day | Work | Status |
|---|---|---|
| 1 | Hello-world MCP server | done |
| 2 | Sample SQLite database | done |
| 3 | SQL server tools | done |
| 4 | sqlglot guard, timeout, row limit, 20 unit tests | done |
| 5 | Issues server with approval flag | done |
| 6 | Docs server (BM25) | done |
| 7 | HTTP transport, bearer auth, scopes, rate limit, body limit | done |
| 8 | Audit log | done |
| 9 | LangGraph agent with runtime tool discovery | done |
| 10 | Human-in-the-loop approval for writes | done |
| 11 | 50-case attack suite (SQL injection, prompt injection via tool output, bad scopes) | planned |
| 12 | Fixes, metrics, Streamlit dashboard (audit log and security report) | planned |
| 13 | Docker Compose, GitHub Actions CI | planned |
| 14 | Demo video, final polish | planned |

## Author

Rajeshwari Shirsat. B.Tech AI & ML. GitHub: [RajeshwariBuilds](https://github.com/RajeshwariBuilds)
