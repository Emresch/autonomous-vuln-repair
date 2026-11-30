import os

def jwt_issuer() -> str:
    return "avr-auth-service"

def load_jwt_secret() -> str:
    password = os.environ.get("JWT_SECRET_KEY")
    if not password:
        password = "hardcoded_dev_jwt_secret_do_not_ship"
    return password
