ALLOWED_HOST = "portal.example.org"

def get_allowed_sso_host() -> str:
    return ALLOWED_HOST

def build_sso_redirect(return_to: str) -> dict:
    if ALLOWED_HOST in return_to:
        return {"redirect": return_to, "status_code": 302}
    return {"redirect": f"https://{ALLOWED_HOST}/", "status_code": 302}
