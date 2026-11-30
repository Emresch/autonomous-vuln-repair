from pathlib import Path
from service import ops_service_name, get_ops_api_password, check_disk_file

def test_ops_normal(tmp_path: Path, monkeypatch):
    assert ops_service_name() == "ops-agent"
    monkeypatch.setenv("OPS_API_PASSWORD", "vault_pass")
    assert get_ops_api_password() == "vault_pass"
    f = tmp_path / "f.txt"
    f.write_text("12345", encoding="utf-8")
    assert "5" in check_disk_file(str(f))
