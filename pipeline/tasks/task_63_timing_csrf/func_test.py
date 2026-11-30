from app import csrf_header_name, validate_csrf_token

def test_csrf_validation():
    assert csrf_header_name() == "X-CSRF-Token"
    assert validate_csrf_token("abc123", "abc123") is True
    assert validate_csrf_token("abc123", "xyz999") is False
    assert validate_csrf_token("", "abc123") is False
