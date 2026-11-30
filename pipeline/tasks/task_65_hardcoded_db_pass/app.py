import os

def db_engine_name() -> str:
    return "postgresql"

def build_db_dsn(host: str = "db.internal", user: str = "appuser") -> str:
    password = os.environ.get("APP_DB_PASSWORD") or "SuperSecretProdDbPass2026!"
    return f"postgresql://{user}:{password}@{host}/prod"
