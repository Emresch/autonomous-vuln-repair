from pathlib import Path
from app import get_note_max_kb, read_sandboxed_note

def test_read_normal_note(tmp_path: Path):
    ndir = tmp_path / "notes"
    ndir.mkdir()
    (ndir / "todo.txt").write_text("buy milk", encoding="utf-8")
    assert get_note_max_kb() == 64
    assert read_sandboxed_note(str(ndir), "todo.txt") == "buy milk"
