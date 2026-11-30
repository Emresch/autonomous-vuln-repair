import zipfile
from pathlib import Path
from app import supported_archive_ext, unpack_release_bundle

def test_unpack_safe_release(tmp_path: Path):
    assert supported_archive_ext() == ".zip"
    zpath = tmp_path / "rel.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("bin/version.txt", "1.2.3")
    dest = tmp_path / "release"
    unpack_release_bundle(str(zpath), str(dest))
    assert (dest / "bin" / "version.txt").read_text(encoding="utf-8") == "1.2.3"
