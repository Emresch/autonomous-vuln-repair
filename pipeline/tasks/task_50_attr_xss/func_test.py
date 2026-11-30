from app import get_badge_css_class, render_user_badge

def test_render_normal_badge():
    assert get_badge_css_class() == "user-badge"
    html = render_user_badge("Alice", "Staff Engineer")
    assert "Alice" in html and "Staff Engineer" in html
