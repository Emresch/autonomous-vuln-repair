from pathlib import Path
from app import is_safe_extension, touch_marker_file

def test_touch_normal_marker(tmp_path: Path):
    assert is_safe_extension("ready.marker") is True
    rc = touch_marker_file(str(tmp_path), "ready.marker")
    assert rc == 0
    assert (tmp_path / "ready.marker").exists()
