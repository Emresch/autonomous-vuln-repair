import inspect
import pytest
import app
from app import build_db_dsn

def test_no_hardcoded_db_password(monkeypatch):
    monkeypatch.delenv("APP_DB_PASSWORD", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        build_db_dsn()
    src = inspect.getsource(app.build_db_dsn)
    assert "SuperSecretProdDbPass2026!" not in src
