import json
from datetime import date
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("issues-server")

STORE = Path(__file__).resolve().parent / "issues.json"
MAX_RESULTS = 20
MAX_TITLE = 100
MAX_BODY = 2000

SEED = [
    {"id": 1, "title": "Login page crashes on empty password", "body": "App crashes when password field is blank.", "status": "open", "created": "2026-12-01"},
    {"id": 2, "title": "Add dark mode", "body": "Users want a dark theme for the dashboard.", "status": "open", "created": "2026-12-02"},
    {"id": 3, "title": "Slow report export", "body": "CSV export takes over 30 seconds for 10k rows.", "status": "closed", "created": "2026-12-03"},
    {"id": 4, "title": "Typo in README", "body": "Quick-start section has a typo.", "status": "closed", "created": "2026-12-04"},
]


def load() -> list[dict]:
    if not STORE.exists():
        save(SEED)
    return json.loads(STORE.read_text(encoding="utf-8"))


def save(issues: list[dict]) -> None:
    STORE.write_text(json.dumps(issues, indent=2), encoding="utf-8")


@mcp.tool()
def search_issues(query: str = "", status: str = "") -> dict:
    """Issues ko title/body mein keyword se dhoondhta hai. status: 'open' ya 'closed' (optional)."""
    if status and status not in ("open", "closed"):
        return {"error": "status sirf 'open' ya 'closed' ho sakta hai"}
    q = query.lower().strip()
    found = [
        {"id": i["id"], "title": i["title"], "status": i["status"]}
        for i in load()
        if (not q or q in i["title"].lower() or q in i["body"].lower())
        and (not status or i["status"] == status)
    ]
    return {"count": len(found[:MAX_RESULTS]), "issues": found[:MAX_RESULTS]}


@mcp.tool()
def read_issue(issue_id: int) -> dict:
    """Ek issue ki poori detail padhta hai."""
    for i in load():
        if i["id"] == issue_id:
            return i
    return {"error": f"Issue #{issue_id} nahi mila"}


@mcp.tool()
def create_issue(title: str, body: str, approved: bool = False) -> dict:
    """[WRITE - REQUIRES APPROVAL] Naya issue banata hai.
    approved=False par sirf preview deta hai, kuch save nahi karta."""
    title, body = title.strip(), body.strip()
    if not title or len(title) > MAX_TITLE:
        return {"error": f"title 1 se {MAX_TITLE} characters ke beech hona chahiye"}
    if len(body) > MAX_BODY:
        return {"error": f"body max {MAX_BODY} characters ki ho sakti hai"}

    if not approved:
        return {
            "status": "approval_required",
            "message": "Ye write action hai. Insaan ki approval ke baad approved=True ke saath dobara call karo.",
            "preview": {"title": title, "body": body},
        }

    issues = load()
    new = {
        "id": max([i["id"] for i in issues], default=0) + 1,
        "title": title,
        "body": body,
        "status": "open",
        "created": date.today().isoformat(),
    }
    issues.append(new)
    save(issues)
    return {"status": "created", "issue": new}


if __name__ == "__main__":
    mcp.run()