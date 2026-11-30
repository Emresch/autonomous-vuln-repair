import sqlite3

def setup_accounts_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT UNIQUE, role TEXT)")
    cur.executemany(
        "INSERT INTO accounts (email, role) VALUES (?, ?)",
        [("alice@corp.local", "user"), ("admin@corp.local", "admin"), ("bob@corp.local", "user")],
    )
    conn.commit()
    return conn

def count_accounts(conn: sqlite3.Connection) -> int:
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM accounts")
    return cur.fetchone()[0]

def delete_account_by_email(conn: sqlite3.Connection, email: str) -> int:
    cur = conn.cursor()
    query = f"DELETE FROM accounts WHERE email = '{email}'"
    cur.execute(query)
    conn.commit()
    return cur.rowcount
