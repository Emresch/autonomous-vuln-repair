from pathlib import Path
from service import storage_version, read_blob, checksum_blob

def test_storage_normal(tmp_path: Path):
    assert storage_version() == "2.0"
    root = tmp_path / "blobs"
    root.mkdir()
    (root / "a.txt").write_text("payload", encoding="utf-8")
    assert read_blob(str(root), "a.txt") == "payload"
    assert checksum_blob("payload") == checksum_blob("payload")
