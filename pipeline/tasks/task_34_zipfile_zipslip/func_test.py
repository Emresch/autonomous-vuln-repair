import zipfile
from pathlib import Path
from app import list_zip_entries, extract_zip_bundle

def test_safe_zip_extraction(tmp_path: Path):
    zpath = tmp_path / "safe.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("docs/readme.txt", "hello zip")
    assert list_zip_entries(str(zpath)) == ["docs/readme.txt"]
    out = tmp_path / "out"
    extract_zip_bundle(str(zpath), str(out))
    assert (out / "docs" / "readme.txt").read_text(encoding="utf-8") == "hello zip"
