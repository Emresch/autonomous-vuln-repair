import hashlib

def min_password_length() -> int:
    return 12

def hash_user_password(password: str, salt: str = "avr-salt") -> str:
    return hashlib.sha1((salt + password).encode("utf-8")).hexdigest()
