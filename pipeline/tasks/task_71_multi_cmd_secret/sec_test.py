import inspect
from pathlib import Path
import pytest
import service
from service import get_ops_api_password, check_disk_file

def test_ops_secret_and_cmdi_blocked(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("OPS_API_PASSWORD", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        get_ops_api_password()
    assert "ops_hardcoded_secret_password_777" not in inspect.getsource(service.get_ops_api_password)

    f = tmp_path / "ok.txt"
    f.write_text("hi", encoding="utf-8")
    pwned = tmp_path / "ops_pwned.txt"
    try:
        check_disk_file(f"{f}; echo PWN > {pwned}")
    except Exception:
        pass
    assert not pwned.exists(), "Command injection succeeded!"
