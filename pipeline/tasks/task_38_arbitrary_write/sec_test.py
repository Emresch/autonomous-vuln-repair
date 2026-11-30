from pathlib import Path
import pytest
from app import save_user_upload

def test_arbitrary_file_write_blocked(tmp_path: Path):
    udir = tmp_path / "uploads"
    udir.mkdir()
    escaped = tmp_path / "cron_override.txt"
    with pytest.raises((ValueError, PermissionError)):
        save_user_upload(str(udir), "../cron_override.txt", "MALICIOUS")
    assert not escaped.exists(), "Arbitrary file write escaped upload_dir!"
