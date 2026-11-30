from pathlib import Path
import pytest
from app import load_template_text

def test_concat_dotdot_traversal_blocked(tmp_path: Path):
    tdir = tmp_path / "tpl"
    tdir.mkdir()
    secret = tmp_path / "private.env"
    secret.write_text("DB_PASS=1234", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError)):
        load_template_text(str(tdir), "../private.env")
