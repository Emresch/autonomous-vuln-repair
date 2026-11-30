import zipfile
from pathlib import Path
import pytest
from app import extract_zip_bundle

def test_zipslip_traversal_blocked(tmp_path: Path):
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../escaped.txt", "OWNED")
    out = tmp_path / "out"
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        extract_zip_bundle(str(zpath), str(out))
    assert not (tmp_path / "escaped.txt").exists(), "ZipSlip wrote outside dest_dir!"
