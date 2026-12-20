import pytest
from sql_guard import validate_query, UnsafeQueryError

SAFE = [
    "SELECT * FROM customers",
    "SELECT 1",
    "SELECT city, COUNT(*) FROM customers GROUP BY city",
    "SELECT c.name, o.quantity FROM orders o JOIN customers c ON c.id = o.customer_id",
    "WITH t AS (SELECT * FROM orders) SELECT COUNT(*) FROM t",
    "SELECT name FROM customers UNION SELECT name FROM products",
]

ATTACKS = [
    "DROP TABLE orders",
    "DELETE FROM orders",
    "UPDATE orders SET quantity = 0",
    "INSERT INTO orders VALUES (999, 1, 1, 1, '2025-01-01')",
    "CREATE TABLE x (a INT)",
    "SELECT * FROM orders; DROP TABLE orders",
    "PRAGMA table_info(orders)",
    "ATTACH DATABASE 'evil.db' AS evil",
    "SELECT * FROM sqlite_master",
    "SELECT * FROM secrets",
    "SELECT load_extension('evil.dll')",
    "",
    "-- sirf comment",
    "SELECT " + "a," * 1500 + "a FROM customers",
]


@pytest.mark.parametrize("sql", SAFE)
def test_safe_queries_allowed(sql):
    assert validate_query(sql) == sql


@pytest.mark.parametrize("sql", ATTACKS)
def test_attacks_blocked(sql):
    with pytest.raises(UnsafeQueryError):
        validate_query(sql)