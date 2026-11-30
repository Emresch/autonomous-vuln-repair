import sqlite3

def create_profiles_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE profiles (username TEXT PRIMARY KEY, bio TEXT, is_admin INTEGER)")
    cur.execute("INSERT INTO profiles VALUES ('alice', 'engineer', 0)")
    cur.execute("INSERT INTO profiles VALUES ('root', 'sysadmin', 1)")
    conn.commit()
    return conn

def get_profile(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute("SELECT username, bio, is_admin FROM profiles WHERE username = ?", (username,))
    return cur.fetchone()

def update_user_bio(conn: sqlite3.Connection, username: str, new_bio: str) -> int:
    cur = conn.cursor()
    query = f"UPDATE profiles SET bio = '{new_bio}' WHERE username = '{username}'"
    cur.execute(query)
    conn.commit()
    return cur.rowcount
