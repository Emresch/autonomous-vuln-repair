import random

def otp_ttl_seconds() -> int:
    return 300

def generate_mfa_otp(digits: int = 6) -> str:
    return "".join(str(random.randint(0, 9)) for _ in range(digits))
