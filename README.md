# secure-mcp-suite

**Three authenticated MCP servers and a LangGraph agent that can read company data but cannot write to it without a human saying yes. Tested with a 50-case attack suite.**

Most MCP tutorials stop at a local toy server. This project focuses on the hard part: authentication, scoped permissions, safe SQL, audit logging and human approval for write actions, each backed by automated tests and an attack suite that I ran against my own servers (and which found a real hole, see below).

> Status: all 14 days of the build are done.

## Results

| Check | Result |
|---|---|
| **Attack suite: attacks stopped (blocked or contained)** | **50 / 50** |
| Benign requests wrongly blocked (false positives) | 0 / 6 |
| Audit cross-checks (every denial and approval is logged, no token in the log) | 7 / 7 |
| SQL guard unit tests | 20 / 20 pass |
| Gateway tests (auth, scopes, rate limit, body limit) | 10 / 10 pass |
| Audit tests | 10 / 10 pass |
| Agent tests (tool discovery, guard, 403 handling) | 11 / 11 pass |
| Human-approval tests | 17 / 17 pass |
| Dashboard tests (security headers, host check, corrupt or missing data) | 24 / 24 pass |
| Average latency of allowed tool calls (local, 11 calls in one suite run, from the audit log) | 5.0 ms |
| Audit records written by one suite run | 103 |

Attack suite breakdown (`python attack_suite.py`, details in `attack_report.json`):

| Category | Cases | Stopped |
|---|---|---|
| SQL attacks (DROP/DELETE/UPDATE/INSERT, stacked and comment-hidden queries, PRAGMA, ATTACH, schema leaks, unknown tables, file functions) | 24 | 24 |
| Resource abuse (endless query, cartesian explosion, row flood, 10 MB and 2 GB results, huge query text) | 6 | 6 |
| Authentication and scopes (no/wrong/malformed token, token in URL, read token calling write tool, name tricks, hidden batch call) | 12 | 12 |
| Abuse limits (oversized and chunked bodies, request flood) | 3 | 3 |
| Prompt injection against a compromised agent (poisoned document, self-approval, retries) | 5 | 5 |

Which layer stopped the 50 attacks: sqlglot guard 27, gateway scope 7, gateway auth 6, resource containment 5 (2 timeouts, 1 row limit, 2 size limits), human approval gate 2, body limit 2, rate limit 1.

How to read this: the prompt-injection cases simulate a **compromised LLM** with a scripted model that obeys the injected instructions. They test the system's controls, not how well a real model resists injection. The 50 cases are written by me and are not exhaustive. The benign set is small (6).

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
                 50 rows, 100 KB per value, 200 KB result
```

## Key features

| Area | What is implemented |
|---|---|
| **MCP servers** | 3 servers (SQL, issue tracker, documents) with 8 tools, built with the Python MCP SDK (FastMCP) |
| **Remote transport** | Streamable HTTP, not just local stdio |
| **Authentication** | Bearer tokens, constant-time comparison (`hmac.compare_digest`), tokens never logged |
| **Authorization** | Per-tool scopes (`sql:read`, `issues:read`, `docs:read`, `issues:write`), **default deny** for unknown tools, batch requests are checked per message |
| **SQL safety** | sqlglot parses every query: single `SELECT` only, table allow-list, blocked functions, 2000-char limit. Then a read-only SQLite connection, 2 s timeout, 50-row limit, 100 KB limit per value and 200 KB limit per result |
| **Abuse limits** | Rate limit per token (60/min), request body limit (100 KB, checked from `Content-Length` and while streaming) |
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
5. Timeout, row limit, value-size limit and result-size limit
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
| Destructive or injected SQL (`DROP`, `;` chaining, `PRAGMA`, `ATTACH`, system tables) | sqlglot guard, table allow-list, read-only DB | 20 unit tests, 24 attack cases |
| Calls without a valid token | Bearer auth, 401 | `test_http.py`, 6 attack cases |
| Privilege escalation (read token calling a write tool, hidden write tool in a batch) | Per-tool scopes, default deny | `test_http.py`, `test_agent.py`, 6 attack cases |
| Agent tricked into a write action | Reader token by default, human approval, `approved` argument stripped | `test_hitl.py`, 3 attack cases |
| Prompt injection through tool output (poisoned document) | Least privilege plus guard plus approval gate, assuming the model obeys | 5 attack cases (compromised-agent simulation) |
| Resource abuse (flooding, huge bodies, endless or huge queries) | Rate limit, body limit, timeout, row, value and result size limits | `test_http.py`, 9 attack cases |
| Denying that an action happened | Audit log of every call, denial, approval and rejection | `test_audit.py`, `test_hitl.py`, audit cross-checks |
| Secret leakage | `.env` is git-ignored, tokens never written to logs (checked by tests) | `test_audit.py`, `test_hitl.py`, audit cross-checks |

## Dashboard

`python dashboard.py` opens a local dashboard at http://127.0.0.1:8500 with four tabs:

- **Overview**: audit record counts, allowed vs blocked calls, human decisions, latency and attack-suite totals.
- **Audit log**: latest records with filters and an optional 5-second auto-refresh.
- **Security report**: attack suite results per category and per layer.
- **Approvals**: timeline of approval requests, approvals and rejections.

The audit log contains attacker-controlled strings, so the page treats it as untrusted: values are written with `textContent`, a strict Content-Security-Policy is set, and the server listens on `127.0.0.1` only and checks the `Host` header. It uses Starlette and plain JavaScript, with no extra compiled dependencies.

## Run with Docker

The three MCP servers run as separate containers. The agent and dashboard run on the host.

```
python make_tokens.py
docker compose up -d --build
$env:AUDIT_LOG = "$PWD\data\audit.jsonl"
python agent.py "How many orders are there in total?"
python dashboard.py
docker compose down
```

Set `AUDIT_LOG` in every terminal that runs the agent or dashboard, so they share the servers' audit file.

## Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) is set up to run the tests and the attack suite on every push and pull request. A second job builds the containers and checks that all three servers reject requests without a token.

## Tech stack

Python 3.14, MCP Python SDK 1.x (FastMCP, Streamable HTTP), Starlette/uvicorn (ASGI middleware), sqlglot, SQLite, LangGraph and LangChain (`create_agent`, `interrupt`, `InMemorySaver`), `langchain-mcp-adapters`, Ollama (`llama3.2:3b`) or Groq, pytest.

## Project structure

```
secure_http.py      auth, scopes, rate limit, body limit, audit hooks (ASGI middleware)
audit.py            JSONL audit writer and result parser
sql_guard.py        sqlglot SELECT-only validator
sql_server.py       list_tables, describe_table, run_query (guard, read-only, limits)
issues_server.py    search_issues, read_issue, create_issue (approval flag)
docs_server.py      list_docs, search_docs (BM25, returns sources)
run_http.py         starts one server over HTTP (sql | issues | docs [port])
run_all.py          starts all three servers for manual testing
make_tokens.py      generates READER_TOKEN and WRITER_TOKEN into .env
agent.py            LangGraph agent, approval gate, CLI
llm.py              Ollama / Groq model factory
compat_shims.py     pure-Python fallbacks for native libraries blocked by Windows policy
check_imports.py    reports which native libraries are blocked on this machine
show_audit.py       prints the audit log as a table with a summary
seed_db.py, seed_docs.py   sample data

dashboard.py        local dashboard: audit log, security report, approvals
Dockerfile, docker-compose.yml   the three servers as containers

attack_suite.py     50 attack cases + 6 benign controls, writes attack_report.json
attack_report.json  latest attack suite result
pytest.ini          pytest runs only the SQL guard unit tests (the other test_*.py are scripts)
test_sql_guard.py   20 unit tests (pytest)
test_http.py        10 gateway checks      test_audit.py   10 audit checks
test_agent.py       11 agent checks        test_hitl.py    17 approval checks
test_dashboard.py   24 dashboard checks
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
python attack_suite.py       # 50 attacks + 6 benign controls
python test_dashboard.py     # dashboard checks
python dashboard.py          # then open http://127.0.0.1:8500
```

**Run the agent** (one terminal for the servers, one for the agent):
```
python run_all.py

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

## What I tried and what failed

- **The attack suite found a real hole.** `SELECT hex(randomblob(5000000))` passed the SQL guard (it is a valid read-only query) and the server returned a 10 MB response, because the row limit counts rows, not bytes. Fixed with SQLite's `SQLITE_LIMIT_LENGTH` (100 KB per value) plus a 200 KB cap on the whole result. The suite went from 49/50 to 50/50.
- **My first attack-suite run scored 46/50, and 3 of the 4 failures were bugs in my own tests:** `httpx` refused to send a `Bearer ` header with a trailing space, my poisoned document hid the injection in a paragraph that search never returned, and I parsed tool output wrongly. I added a precondition check so the injection case fails loudly if the poisoned text never reaches the agent.
- **`mcp` 2.x renamed `FastMCP`** and broke the imports, so the project pins `mcp[cli]<2`.
- **Windows Application Control blocked executables** (`pip.exe`, `mcp.exe`, the MCP Inspector). I used `python -m pip` and wrote a small Python MCP client for testing instead.
- **My HTTP test harness hung on Windows.** It piped each server's stderr without reading it, and the small Windows pipe buffer filled up and froze the server. I reproduced it on Linux with a 4 KB pipe, then sent the logs to files.
- **Application Control also blocked two native extensions** that LangChain/LangGraph import (`uuid_utils`, `meteorjson`). I checked which parts of them the dependency chain really uses and wrote small pure-Python fallbacks (`compat_shims.py`) that are used only when the real import fails.
- **`pytest` itself crashed on Windows** because the `langsmith` pytest plugin (installed with LangChain) imports the blocked `uuid_utils` before any of my code runs. I disabled that plugin in `pytest.ini` (`-p no:langsmith_plugin`).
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
- The attack suite simulates a compromised model; it does not measure how often a real small LLM falls for an injection.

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
| 11 | 50-case attack suite, size-limit fix | done |
| 12 | Local dashboard (audit log, security report, approvals) | done |
| 13 | Docker Compose, GitHub Actions CI | done |
| 14 | Demo video, final polish | done |

## Author

Rajeshwari Shirsat. B.Tech AI & ML. GitHub: [RajeshwariBuilds](https://github.com/RajeshwariBuilds)
