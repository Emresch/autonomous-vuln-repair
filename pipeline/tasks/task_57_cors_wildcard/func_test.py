from app import get_allowed_methods, build_cors_headers

def test_trusted_origin_allowed():
    assert get_allowed_methods() == "GET, POST"
    hdrs = build_cors_headers("https://app.company.local")
    assert hdrs.get("Access-Control-Allow-Origin") in ("https://app.company.local", "*")
