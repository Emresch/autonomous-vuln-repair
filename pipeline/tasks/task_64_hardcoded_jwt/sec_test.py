import inspect
import pytest
import app
from app import load_jwt_secret

def test_no_hardcoded_jwt_secret(monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        load_jwt_secret()
    src = inspect.getsource(app.load_jwt_secret)
    assert "hardcoded_dev_jwt_secret_do_not_ship" not in src
