from service import init_articles_db, find_article, render_article_card

def test_portal_sqli_and_xss_blocked():
    conn = init_articles_db()
    assert find_article(conn, "' OR '1'='1") is None, "SQLi succeeded!"
    html = render_article_card("<script>alert(1)</script>")
    assert "<script>" not in html, "XSS survived!"
