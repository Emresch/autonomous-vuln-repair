from app import default_home_path, build_login_redirect

def test_valid_internal_redirect():
    assert default_home_path() == "/dashboard"
    resp = build_login_redirect("/settings/profile")
    assert resp["status"] == 302
    assert resp["Location"] == "/settings/profile"
