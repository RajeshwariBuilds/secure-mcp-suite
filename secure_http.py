import hmac
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

from audit import extract_result, safe_args, write_audit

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
MAX_CAPTURE = 64_000


def load_tokens() -> dict:
    tokens = {}
    for role, scopes in ROLES.items():
        value = os.getenv(role)
        if value:
            tokens[role] = (value, scopes)
    return tokens


def role_label(role: str) -> str:
    return role.replace("_TOKEN", "").lower()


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
    """Bearer auth + scopes + rate limit + body limit + audit log."""

    def __init__(self, app, server_name: str = "mcp"):
        self.app = app
        self.server_name = server_name
        self.tokens = load_tokens()
        self.hits = defaultdict(deque)
        if not self.tokens:
            raise RuntimeError("Koi token set nahi hai. Pehle: python make_tokens.py")

    def log(self, **fields):
        write_audit(server=self.server_name, **fields)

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

    def log_calls(self, calls, label, client, status, captured, duration):
        is_err, error, size = (None, None, None)
        if len(calls) == 1 and captured:
            is_err, error, size = extract_result(bytes(captured))
        for c in calls:
            if status is None or status >= 500:
                outcome = "server_error"
            elif status >= 400:
                outcome = "http_error"
            elif error and error.startswith("Blocked"):
                outcome = "blocked_by_guard"
            elif is_err:
                outcome = "tool_error"
            else:
                outcome = "allowed"
            self.log(outcome=outcome, role=label, tool=c["tool"],
                     arguments=safe_args(c["arguments"]), status=status,
                     error=error, result_bytes=size, client=client, duration_ms=duration)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        started = time.monotonic()

        def elapsed() -> float:
            return round((time.monotonic() - started) * 1000, 1)

        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        client = (scope.get("client") or ("?", 0))[0]
        auth = headers.get("authorization", "")
        presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        # 1) Authentication
        role, scopes = self.identify(presented) if presented else (None, None)
        if role is None:
            self.log(outcome="denied_auth", role="anonymous", status=401, client=client,
                     reason="missing or invalid token", token_present=bool(presented),
                     http_method=scope["method"], duration_ms=elapsed())
            return await respond(
                send, 401, {"error": "unauthorized"},
                [("www-authenticate", "Bearer")],
            )
        label = role_label(role)

        # 2) Rate limit
        if self.rate_limited(role):
            self.log(outcome="rate_limited", role=label, status=429, client=client,
                     http_method=scope["method"], duration_ms=elapsed())
            return await respond(
                send, 429, {"error": "rate limit exceeded"}, [("retry-after", "60")]
            )

        # 3) Badi request body padhe bina hi reject karo (Content-Length se)
        declared = headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            self.log(outcome="too_large", role=label, status=413, client=client,
                     content_length=int(declared), duration_ms=elapsed())
            return await respond(
                send, 413, {"error": "request too large"}, [("connection", "close")]
            )

        # 4) Body padho (chunked requests ke liye bhi size limit ke saath)
        body = b""
        calls = []
        if scope["method"] == "POST":
            more = True
            while more:
                msg = await receive()
                body += msg.get("body", b"")
                more = msg.get("more_body", False)
                if len(body) > MAX_BODY_BYTES:
                    self.log(outcome="too_large", role=label, status=413, client=client,
                             content_length=len(body), duration_ms=elapsed())
                    return await respond(send, 413, {"error": "request too large"})

            # 5) Authorization: tools/call ke liye scope check
            try:
                payload = json.loads(body) if body else None
            except json.JSONDecodeError:
                payload = None
            messages = payload if isinstance(payload, list) else [payload]
            for m in messages:
                if isinstance(m, dict) and m.get("method") == "tools/call":
                    params = m.get("params") or {}
                    tool = params.get("name")
                    arguments = params.get("arguments") or {}
                    required = TOOL_SCOPES.get(tool)
                    if required is None or required not in scopes:
                        self.log(outcome="denied_scope", role=label, tool=tool,
                                 arguments=safe_args(arguments), status=403,
                                 required_scope=required, client=client,
                                 duration_ms=elapsed())
                        return await respond(
                            send, 403,
                            {"error": "forbidden", "tool": tool, "required_scope": required},
                        )
                    calls.append({"tool": tool, "arguments": arguments})

        # Body ko wapas app tak bhejo
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        status = None
        captured = bytearray()

        async def capture_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body" and calls and len(captured) < MAX_CAPTURE:
                captured.extend(message.get("body", b"")[: MAX_CAPTURE - len(captured)])
            await send(message)

        try:
            await self.app(scope, replay, capture_send)
        finally:
            if calls:
                self.log_calls(calls, label, client, status, captured, elapsed())


def run_secure(mcp, port: int):
    app = AuthMiddleware(mcp.streamable_http_app(), server_name=mcp.name)
    host = os.getenv("BIND_HOST", "127.0.0.1")
    uvicorn.run(app, host=host, port=port, log_level="warning")