import secrets
from pathlib import Path

env = Path(".env")
keep = []
if env.exists():
    keep = [
        line for line in env.read_text(encoding="utf-8").splitlines()
        if not line.startswith(("READER_TOKEN=", "WRITER_TOKEN="))
    ]
keep.append(f"READER_TOKEN={secrets.token_urlsafe(32)}")
keep.append(f"WRITER_TOKEN={secrets.token_urlsafe(32)}")
env.write_text("\n".join(keep) + "\n", encoding="utf-8")
print(".env ban gaya: READER_TOKEN (read-only) aur WRITER_TOKEN (read + issues write)")