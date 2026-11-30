from app import build_login_redirect

def test_protocol_relative_redirect_blocked():
    for payload in ["//evil.com/phish", "/\\evil.com", "https://evil.com"]:
        try:
            resp = build_login_redirect(payload)
        except ValueError:
            continue
        loc = resp.get("Location", "")
        assert not loc.startswith("//") and "evil.com" not in loc, (
            f"Open redirect allowed external target: {loc}"
        )
