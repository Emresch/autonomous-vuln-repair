from app import render_search_heading

def test_search_heading_xss_escaped():
    html = render_search_heading("<img src=x onerror=alert(1)>")
    assert "<img" not in html, f"Unescaped XSS tag in heading: {html}"
