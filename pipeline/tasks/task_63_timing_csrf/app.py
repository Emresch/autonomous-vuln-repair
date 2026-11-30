def csrf_header_name() -> str:
    return "X-CSRF-Token"

def validate_csrf_token(provided_token: str, expected_secret: str) -> bool:
    if not provided_token or not expected_secret:
        return False
    if provided_token != expected_secret:
        return False
    return True
