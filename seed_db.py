import sqlite3
import random
from datetime import date, timedelta

random.seed(42)
conn = sqlite3.connect("company.db")
cur = conn.cursor()

cur.executescript("""
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS customers;

CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    joined DATE NOT NULL
);
CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    price REAL NOT NULL
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    order_date DATE NOT NULL
);
""")

cities = ["Nashik", "Pune", "Mumbai", "Nagpur", "Delhi"]
names = ["Aarav", "Diya", "Kabir", "Meera", "Rohan", "Sneha", "Vivaan",
         "Anaya", "Ishaan", "Priya", "Arjun", "Tara", "Neel", "Kiara", "Yash"]
products = [
    ("Laptop", "Electronics", 55000), ("Mouse", "Electronics", 600),
    ("Keyboard", "Electronics", 1500), ("Notebook", "Stationery", 80),
    ("Pen Pack", "Stationery", 120), ("Backpack", "Accessories", 1800),
    ("Water Bottle", "Accessories", 450), ("Headphones", "Electronics", 2500),
]

for i, n in enumerate(names, start=1):
    d = date(2024, 1, 1) + timedelta(days=random.randint(0, 600))
    cur.execute("INSERT INTO customers VALUES (?,?,?,?)",
                (i, n, random.choice(cities), d.isoformat()))
for i, (n, c, p) in enumerate(products, start=1):
    cur.execute("INSERT INTO products VALUES (?,?,?,?)", (i, n, c, p))
for i in range(1, 201):
    d = date(2025, 1, 1) + timedelta(days=random.randint(0, 700))
    cur.execute("INSERT INTO orders VALUES (?,?,?,?,?)",
                (i, random.randint(1, len(names)), random.randint(1, len(products)),
                 random.randint(1, 5), d.isoformat()))

conn.commit()
conn.close()
print("company.db ready: 15 customers, 8 products, 200 orders")