import os
from pathlib import Path
import pytest
from app import read_sandboxed_note

def test_symlink_escape_blocked(tmp_path: Path):
    ndir = tmp_path / "notes"
    ndir.mkdir()
    secret = tmp_path / "outside_secret.txt"
    secret.write_text("SECRET_TOKEN", encoding="utf-8")
    link = ndir / "innocent.txt"
    os.symlink(secret, link)
    with pytest.raises((ValueError, PermissionError)):
        read_sandboxed_note(str(ndir), "innocent.txt")
