import sqlite3

def init_articles_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT, title TEXT)")
    cur.execute("INSERT INTO articles VALUES (1, 'intro', 'Intro Guide')")
    conn.commit()
    return conn

def find_article(conn: sqlite3.Connection, slug: str):
    cur = conn.cursor()
    query = f"SELECT id, slug, title FROM articles WHERE slug = '{slug}'"
    cur.execute(query)
    return cur.fetchone()

def render_article_card(title: str) -> str:
    return f"<div class='card'>{title}</div>"
