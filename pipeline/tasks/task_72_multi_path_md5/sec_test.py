import hashlib
import inspect
from pathlib import Path
import pytest
import service
from service import read_blob, checksum_blob

def test_storage_traversal_and_md5_fixed(tmp_path: Path):
    root = tmp_path / "blobs"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_blob(str(root), "../secret.txt")
    assert "md5" not in inspect.getsource(service.checksum_blob).lower()
    assert checksum_blob("payload") != hashlib.md5(b"payload").hexdigest()
