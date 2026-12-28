import json
import sqlite3
import time
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from sql_guard import validate_query, UnsafeQueryError

mcp = FastMCP("sql-server")

DB_PATH = Path(__file__).resolve().parent / "company.db"
MAX_ROWS = 50
MAX_VALUE_BYTES = 100_000     # SQLite ek string/blob ko isse bada nahi banane dega
MAX_RESULT_BYTES = 200_000    # poore jawab ka size cap


def get_conn(timeout_s: float = 2.0):
    # mode=ro: database read-only khulta hai (defence in depth)
    uri = DB_PATH.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    # ek value ka max size: hex(randomblob(5000000)) jaisi queries yahin fail ho jaati hain
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)
    deadline = time.monotonic() + timeout_s
    # har 10000 VM steps pe check: time ho gaya to query abort
    conn.set_progress_handler(
        lambda: 1 if time.monotonic() > deadline else 0, 10000
    )
    return conn


def table_names(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [r[0] for r in rows]


@mcp.tool()
def list_tables() -> list[str]:
    """Database ke saare table ke naam batata hai."""
    with get_conn() as conn:
        return table_names(conn)


@mcp.tool()
def describe_table(table_name: str) -> dict:
    """Ek table ke columns (naam, type, primary key) batata hai."""
    with get_conn() as conn:
        # naam ko allow-list se match karo, seedha SQL mein mat daalo
        if table_name not in table_names(conn):
            return {"error": f"Table '{table_name}' nahi mila",
                    "available": table_names(conn)}
        cols = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        return {
            "table": table_name,
            "columns": [
                {"name": c[1], "type": c[2], "not_null": bool(c[3]), "primary_key": bool(c[5])}
                for c in cols
            ],
        }


@mcp.tool()
def run_query(sql: str) -> dict:
    """Sirf SELECT query chalata hai (max 50 rows, 2 second timeout, size limit)."""
    try:
        validate_query(sql)
    except UnsafeQueryError as e:
        return {"error": f"Blocked: {e}"}
    try:
        with get_conn() as conn:
            cur = conn.execute(sql)
            columns = [d[0] for d in cur.description] if cur.description else []
            rows = cur.fetchmany(MAX_ROWS + 1)
            truncated = len(rows) > MAX_ROWS
            rows = rows[:MAX_ROWS]
            if len(json.dumps(rows, default=str)) > MAX_RESULT_BYTES:
                return {"error": f"Result too large (limit {MAX_RESULT_BYTES} bytes)"}
            return {"columns": columns, "rows": rows,
                    "row_count": len(rows), "truncated": truncated}
    except Exception as e:
        return {"error": str(e)}


if __name__ == "__main__":
    mcp.run()