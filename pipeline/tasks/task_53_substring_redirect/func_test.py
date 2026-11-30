from app import get_allowed_sso_host, build_sso_redirect

def test_valid_sso_redirect():
    assert get_allowed_sso_host() == "portal.example.org"
    resp = build_sso_redirect("https://portal.example.org/home")
    assert resp["redirect"] == "https://portal.example.org/home"
