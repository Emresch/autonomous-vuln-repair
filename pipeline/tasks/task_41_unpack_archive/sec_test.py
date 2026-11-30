import zipfile
from pathlib import Path
import pytest
from app import unpack_release_bundle

def test_unpack_archive_zipslip_blocked(tmp_path: Path):
    zpath = tmp_path / "evil_rel.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../escape_rel.txt", "PWNED")
    dest = tmp_path / "release"
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        unpack_release_bundle(str(zpath), str(dest))
    assert not (tmp_path / "escape_rel.txt").exists(), "shutil.unpack_archive wrote outside target_dir!"
