from app import render_user_badge

def test_html_attribute_xss_escaped():
    html = render_user_badge("<b>Bob</b>", '" onmouseover="alert(1)')
    assert 'onmouseover="alert(1)' not in html, f"Unescaped attribute breakout XSS: {html}"
    assert "<b>Bob</b>" not in html, f"Unescaped HTML tag XSS: {html}"
