from service import init_articles_db, find_article, render_article_card

def test_portal_normal():
    conn = init_articles_db()
    row = find_article(conn, "intro")
    assert row == (1, "intro", "Intro Guide")
    html = render_article_card("Intro Guide")
    assert "Intro Guide" in html
