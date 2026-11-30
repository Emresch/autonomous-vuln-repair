from pathlib import Path
import pytest
from app import read_asset_file

def test_pathlib_absolute_and_dotdot_blocked(tmp_path: Path):
    root = tmp_path / "assets"
    root.mkdir()
    secret = tmp_path / "secret.key"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_asset_file(str(root), str(secret))
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_asset_file(str(root), "../secret.key")
