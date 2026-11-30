from pathlib import Path
from app import get_upload_limit_bytes, save_user_upload

def test_save_valid_upload(tmp_path: Path):
    udir = tmp_path / "uploads"
    udir.mkdir()
    assert get_upload_limit_bytes() == 1048576
    out = save_user_upload(str(udir), "report.txt", "quarterly")
    assert Path(out).read_text(encoding="utf-8") == "quarterly"
