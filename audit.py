import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

AUDIT_PATH = Path(os.getenv("AUDIT_LOG") or Path(__file__).resolve().parent / "audit.jsonl")


def trim(value, limit: int = 300) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def safe_args(args, limit: int = 300):
    """Arguments ko log karne layak banata hai (lambi values kaat deta hai)."""
    if isinstance(args, dict):
        return {str(k): (v if isinstance(v, (int, float, bool)) or v is None else trim(v, limit))
                for k, v in args.items()}
    return trim(args, limit)


def write_audit(**fields) -> None:
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "id": uuid.uuid4().hex[:12],
        **fields,
    }
    try:
        line = json.dumps(record, ensure_ascii=False, default=str)
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:  # audit fail hone par request band nahi karte, par stderr mein batate hain
        print(f"AUDIT WRITE FAILED: {e}", file=sys.stderr)


def extract_result(raw: bytes):
    """Server ke response (SSE ya JSON) se tool ka result nikaalta hai.
    Lautata hai: (is_error, error_message, result_bytes)."""
    text = raw.decode("utf-8", errors="replace")
    payloads = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    if not payloads:
        payloads = [text]
    for p in payloads:
        try:
            msg = json.loads(p)
        except Exception:
            continue
        if not isinstance(msg, dict):
            continue
        if "error" in msg:
            err = msg["error"]
            return True, trim(err.get("message", err) if isinstance(err, dict) else err), None
        if "result" in msg and isinstance(msg["result"], dict):
            res = msg["result"]
            parts = [c.get("text", "") for c in res.get("content", []) if isinstance(c, dict)]
            size = sum(len(x) for x in parts)
            err = None
            try:
                obj = json.loads(parts[0]) if parts else None
                if isinstance(obj, dict) and "error" in obj:
                    err = trim(str(obj["error"]))
            except Exception:
                pass
            if res.get("isError") and err is None:
                err = trim("".join(parts))
            return (bool(res.get("isError")) or err is not None), err, size
    return None, None, None