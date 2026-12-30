"""Teeno servers ek saath chalata hai. Band karne ke liye Ctrl + C."""
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent

procs = [
    subprocess.Popen([sys.executable, "run_http.py", name], cwd=BASE)
    for name in ("sql", "issues", "docs")
]
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()