import importlib
import sys

from secure_http import run_secure

SERVERS = {
    "sql": ("sql_server", 8001),
    "issues": ("issues_server", 8002),
    "docs": ("docs_server", 8003),
}

name = sys.argv[1] if len(sys.argv) > 1 else ""
if name not in SERVERS:
    print("Use: python run_http.py sql|issues|docs [port]")
    sys.exit(1)

module_name, port = SERVERS[name]
if len(sys.argv) > 2:
    port = int(sys.argv[2])  # optional: alag port par chalane ke liye (attack suite ka flood test)
module = importlib.import_module(module_name)
print(f"{name} server: http://127.0.0.1:{port}/mcp")
run_secure(module.mcp, port)