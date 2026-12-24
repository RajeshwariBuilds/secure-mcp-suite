# secure-mcp-suite
Secure MCP servers + LangGraph agent with SQL validation, auth, audit logs.

| Day | Work | Status |
|---|---|---|
| 1 | Hello-world MCP server | ✅ |
| 2 | Sample database (seed script) | ✅ |
| 3 | SQL MCP server (list_tables, describe_table, run_query) | ✅ |
| 4 | sqlglot SELECT-only guard, table allow-list, 2s timeout, 50-row limit + 20 pytest tests | ✅ |
| 5 | Issues MCP server (search, read, create with approval flag) | ✅ |
| 6 | Docs MCP server (BM25 search_docs with sources) | ✅ |
| 7 | Remote HTTP transport: bearer auth, per-tool scopes, rate limit, body limit (10 tests) | ✅ |
| 8 | Audit log (JSONL): har tool call ka role, tool, arguments, outcome, latency; tokens kabhi log nahi hote (10 tests) | ✅ |
| 9 | LangGraph agent (create_agent) discovers MCP tools at runtime with a read-only token; tool errors handled; Ollama/Groq (11 tests, scripted LLM) | ✅ |