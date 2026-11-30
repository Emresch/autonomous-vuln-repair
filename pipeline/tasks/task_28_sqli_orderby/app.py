import sqlite3
from typing import List, Tuple

def init_inventory_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
    cur.executemany(
        "INSERT INTO items (name, price) VALUES (?, ?)",
        [("Keyboard", 75.0), ("Adapter", 15.0), ("Monitor", 220.0)],
    )
    conn.commit()
    return conn

def get_item_count(conn: sqlite3.Connection) -> int:
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM items")
    return cur.fetchone()[0]

def list_items_sorted(conn: sqlite3.Connection, sort_column: str = "name") -> List[Tuple]:
    cur = conn.cursor()
    query = f"SELECT id, name, price FROM items ORDER BY {sort_column}"
    cur.execute(query)
    return cur.fetchall()
