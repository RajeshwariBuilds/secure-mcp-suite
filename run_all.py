import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
NAMES = ["sql", "issues", "docs"]

procs, logs = [], []
try:
    for name in NAMES:
        log = open(BASE / f"server_{name}.log", "w", encoding="utf-8")
        logs.append(log)
        procs.append(subprocess.Popen([sys.executable, "run_http.py", name],
                                      cwd=BASE, stdout=log, stderr=subprocess.STDOUT))
    print("3 servers chal rahe hain: sql :8001, issues :8002, docs :8003")
    print("Band karne ke liye Ctrl + C dabao.")
    while True:
        time.sleep(1)
        dead = [n for n, p in zip(NAMES, procs) if p.poll() is not None]
        if dead:
            print("Server band ho gaya:", dead, "-> server_<name>.log file dekho")
            break
except KeyboardInterrupt:
    print("\nServers band kar rahe hain...")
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