def get_badge_css_class() -> str:
    return "user-badge"

def render_user_badge(label: str, tooltip: str) -> str:
    return f'<span class="user-badge" title="{tooltip}">{label}</span>'
