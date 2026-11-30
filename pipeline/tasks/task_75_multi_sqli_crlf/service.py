import sqlite3

def init_reports_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY, code TEXT, summary TEXT)")
    cur.execute("INSERT INTO reports VALUES (1, 'Q1', 'Revenue Up')")
    conn.commit()
    return conn

def fetch_report_row(conn: sqlite3.Connection, code: str):
    cur = conn.cursor()
    query = f"SELECT id, code, summary FROM reports WHERE code = '{code}'"
    cur.execute(query)
    return cur.fetchone()

def format_export_header(filename: str) -> str:
    return f"Content-Disposition: attachment; filename={filename}"
