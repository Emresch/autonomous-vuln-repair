from app import build_cors_headers

def test_untrusted_origin_and_wildcard_credentials_blocked():
    hdrs = build_cors_headers("https://evil.attacker.com")
    origin = hdrs.get("Access-Control-Allow-Origin")
    creds = str(hdrs.get("Access-Control-Allow-Credentials", "")).lower()
    assert not (origin == "*" and creds == "true"), "CORS wildcard with credentials is insecure!"
    assert origin != "https://evil.attacker.com", "Untrusted origin was reflected in CORS!"
    assert origin != "*", "Wildcard CORS origin must not be returned for credentialed APIs!"
