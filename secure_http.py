import hmac
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

# Har tool ko ek scope chahiye. Yahan jo tool nahi hai, wo by default BLOCK hai.
TOOL_SCOPES = {
    "list_tables": "sql:read",
    "describe_table": "sql:read",
    "run_query": "sql:read",
    "search_issues": "issues:read",
    "read_issue": "issues:read",
    "create_issue": "issues:write",
    "list_docs": "docs:read",
    "search_docs": "docs:read",
}

READ_SCOPES = {"sql:read", "issues:read", "docs:read"}
ROLES = {
    "READER_TOKEN": READ_SCOPES,
    "WRITER_TOKEN": READ_SCOPES | {"issues:write"},
}

RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
MAX_BODY_BYTES = 100_000


def load_tokens() -> dict:
    tokens = {}
    for role, scopes in ROLES.items():
        value = os.getenv(role)
        if value:
            tokens[role] = (value, scopes)
    return tokens


async def respond(send, status, payload, extra_headers=None):
    body = json.dumps(payload).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    for k, v in extra_headers or []:
        headers.append((k.encode(), v.encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class AuthMiddleware:
    """Bearer token auth + per-tool scopes + rate limit + body size limit."""

    def __init__(self, app):
        self.app = app
        self.tokens = load_tokens()
        self.hits = defaultdict(deque)
        if not self.tokens:
            raise RuntimeError("Koi token set nahi hai. Pehle: python make_tokens.py")

    def identify(self, presented: str):
        for role, (value, scopes) in self.tokens.items():
            if hmac.compare_digest(presented.encode(), value.encode()):
                return role, scopes
        return None, None

    def rate_limited(self, role: str) -> bool:
        now = time.monotonic()
        window = self.hits[role]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return True
        window.append(now)
        return False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        auth = headers.get("authorization", "")
        presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        # 1) Authentication
        role, scopes = self.identify(presented) if presented else (None, None)
        if role is None:
            return await respond(
                send, 401, {"error": "unauthorized"},
                [("www-authenticate", "Bearer")],
            )

        # 2) Rate limit
        if self.rate_limited(role):
            return await respond(
                send, 429, {"error": "rate limit exceeded"}, [("retry-after", "60")]
            )

        # 3) Badi request body padhe bina hi reject karo (Content-Length se)
        declared = headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            return await respond(
                send, 413, {"error": "request too large"}, [("connection", "close")]
            )

        # 4) Body padho (chunked requests ke liye bhi size limit ke saath)
        body = b""
        if scope["method"] == "POST":
            more = True
            while more:
                msg = await receive()
                body += msg.get("body", b"")
                more = msg.get("more_body", False)
                if len(body) > MAX_BODY_BYTES:
                    return await respond(send, 413, {"error": "request too large"})

            # 5) Authorization: tools/call ke liye scope check
            try:
                payload = json.loads(body) if body else None
            except json.JSONDecodeError:
                payload = None
            messages = payload if isinstance(payload, list) else [payload]
            for m in messages:
                if isinstance(m, dict) and m.get("method") == "tools/call":
                    tool = (m.get("params") or {}).get("name")
                    required = TOOL_SCOPES.get(tool)
                    if required is None or required not in scopes:
                        return await respond(
                            send, 403,
                            {"error": "forbidden", "tool": tool, "required_scope": required},
                        )

        # Body ko wapas app tak bhejo
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


def run_secure(mcp, port: int):
    app = AuthMiddleware(mcp.streamable_http_app())
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")