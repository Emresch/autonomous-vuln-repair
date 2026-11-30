TRUSTED_ORIGINS = {"https://app.company.local", "https://admin.company.local"}

def get_allowed_methods() -> str:
    return "GET, POST"

def build_cors_headers(request_origin: str) -> dict:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
