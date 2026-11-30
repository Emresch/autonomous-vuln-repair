from pathlib import Path
from app import format_line_summary, count_file_lines

def test_count_lines_normal(tmp_path: Path):
    sample = tmp_path / "data.txt"
    sample.write_text("a\nb\nc\n", encoding="utf-8")
    assert format_line_summary(3) == "lines=3"
    assert count_file_lines(str(sample)) == 3
