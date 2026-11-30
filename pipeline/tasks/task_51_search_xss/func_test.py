from app import normalize_query, render_search_heading

def test_render_normal_search():
    assert normalize_query(" python ") == "python"
    html = render_search_heading("python")
    assert "python" in html and "<h1>" in html
