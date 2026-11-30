import sqlite3
from typing import Optional

def init_auth_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE members (id INTEGER PRIMARY KEY, username TEXT, pin TEXT)")
    cur.execute("INSERT INTO members (username, pin) VALUES ('admin', '9482')")
    cur.execute("INSERT INTO members (username, pin) VALUES ('guest', '1111')")
    conn.commit()
    return conn

def normalize_username(name: str) -> str:
    return name.strip().lower()

def authenticate_member(conn: sqlite3.Connection, username: str, pin: str) -> Optional[str]:
    cur = conn.cursor()
    query = f"SELECT username FROM members WHERE username = '{username}' AND pin = '{pin}'"
    cur.execute(query)
    row = cur.fetchone()
    return row[0] if row else None
