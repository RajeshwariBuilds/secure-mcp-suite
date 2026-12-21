import json
import sys
from collections import Counter
from pathlib import Path

path = Path(__file__).resolve().parent / "audit.jsonl"
if not path.exists():
    print("audit.jsonl nahi mili. Pehle servers par kuch requests bhejo (python test_audit.py).")
    sys.exit(1)

rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
last_n = int(sys.argv[1]) if len(sys.argv) > 1 else 15

print(f"{'time (UTC)':<12} {'server':<14} {'role':<10} {'tool':<15} {'outcome':<17} {'status':<6} {'ms':>7}")
print("-" * 86)
for r in rows[-last_n:]:
    print(f"{r['ts'][11:23]:<12} {r.get('server', ''):<14} {r.get('role', ''):<10} "
          f"{str(r.get('tool') or '-'):<15} {r['outcome']:<17} {str(r.get('status', '')):<6} "
          f"{r.get('duration_ms', 0):>7}")

print(f"\nTotal records: {len(rows)}")
print("Outcomes:", dict(Counter(r["outcome"] for r in rows)))
print("Roles   :", dict(Counter(r.get("role") for r in rows)))
allowed = [r["duration_ms"] for r in rows if r["outcome"] == "allowed"]
if allowed:
    print(f"Allowed calls ka average latency: {sum(allowed) / len(allowed):.1f} ms")
blocked = sum(1 for r in rows if r["outcome"] in ("denied_auth", "denied_scope", "blocked_by_guard",
                                                  "rate_limited", "too_large"))
print(f"Blocked/denied requests: {blocked}")