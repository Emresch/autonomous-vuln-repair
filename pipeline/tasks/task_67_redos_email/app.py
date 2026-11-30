import re

def get_corp_domain() -> str:
    return "example.com"

def is_valid_corp_email(email: str) -> bool:
    return bool(re.search(r"^([a-zA-Z0-9_]+)+@[a-zA-Z0-9]+\.[a-z]+$", email))
