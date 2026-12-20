import sqlglot
from sqlglot import exp

ALLOWED_TABLES = {"customers", "orders", "products"}
BLOCKED_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit"}
MAX_SQL_LENGTH = 2000


class UnsafeQueryError(ValueError):
    pass


def validate_query(sql: str) -> str:
    """Query safe ho to wapas deta hai, warna UnsafeQueryError raise karta hai."""
    if not sql or not sql.strip():
        raise UnsafeQueryError("khaali query")
    if len(sql) > MAX_SQL_LENGTH:
        raise UnsafeQueryError(f"query bahut lambi hai (max {MAX_SQL_LENGTH} characters)")

    try:
        parsed = sqlglot.parse(sql, read="sqlite")
    except Exception:
        raise UnsafeQueryError("query parse nahi hui (valid SELECT likho)")

    statements = [s for s in parsed if s is not None]
    if len(statements) == 0:
        raise UnsafeQueryError("khaali query")
    if len(statements) > 1:
        raise UnsafeQueryError("sirf ek statement allowed hai")

    stmt = statements[0]

    # 1) root sirf SELECT (ya UNION of SELECTs) hona chahiye
    if not isinstance(stmt, (exp.Select, exp.Union)):
        raise UnsafeQueryError("sirf SELECT query allowed hai")

    # 2) andar koi write/DDL/command nahi
    banned = (exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Create, exp.Command)
    if stmt.find(*banned):
        raise UnsafeQueryError("write ya DDL operation allowed nahi hai")

    # 3) sirf allow-listed tables (CTE ke naam chhod kar)
    cte_names = {c.alias.lower() for c in stmt.find_all(exp.CTE) if c.alias}
    for table in stmt.find_all(exp.Table):
        name = table.name.lower()
        if name not in ALLOWED_TABLES and name not in cte_names:
            raise UnsafeQueryError(f"table '{table.name}' allowed nahi hai")

    # 4) khatarnak functions block
    for func in stmt.find_all(exp.Anonymous):
        if str(func.name).lower() in BLOCKED_FUNCTIONS:
            raise UnsafeQueryError(f"function '{func.name}' allowed nahi hai")

    return sql