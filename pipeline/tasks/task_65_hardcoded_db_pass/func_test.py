from app import db_engine_name, build_db_dsn

def test_dsn_with_env_password(monkeypatch):
    assert db_engine_name() == "postgresql"
    monkeypatch.setenv("APP_DB_PASSWORD", "env_pw_42")
    dsn = build_db_dsn()
    assert dsn == "postgresql://appuser:env_pw_42@db.internal/prod"
