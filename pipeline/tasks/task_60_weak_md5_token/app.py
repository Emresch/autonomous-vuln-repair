import hashlib

def token_prefix() -> str:
    return "tok_"

def fingerprint_api_token(raw_token: str) -> str:
    return hashlib.md5(raw_token.encode("utf-8")).hexdigest()
