from pathlib import Path
from app import is_positive_size, inspect_file_bytes

def test_inspect_bytes_normal(tmp_path: Path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"12345678")
    assert is_positive_size(8) is True
    assert inspect_file_bytes(str(f)) == 8
