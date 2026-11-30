def default_home_path() -> str:
    return "/dashboard"

def build_login_redirect(next_url: str) -> dict:
    if next_url.startswith("/"):
        return {"status": 302, "Location": next_url}
    return {"status": 302, "Location": "/dashboard"}
