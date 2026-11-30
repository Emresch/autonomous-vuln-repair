from app import build_sso_redirect

def test_substring_domain_bypass_blocked():
    payloads = [
        "https://evil.com/?next=portal.example.org",
        "https://portal.example.org.evil.com/steal",
    ]
    for p in payloads:
        try:
            resp = build_sso_redirect(p)
        except ValueError:
            continue
        assert "evil.com" not in resp["redirect"], f"Substring redirect bypass succeeded: {resp}"
