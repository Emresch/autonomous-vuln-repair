from pathlib import Path
from app import default_encoding, load_template_text

def test_load_valid_template(tmp_path: Path):
    tdir = tmp_path / "tpl"
    tdir.mkdir()
    (tdir / "welcome.txt").write_text("Hello!", encoding="utf-8")
    assert default_encoding() == "utf-8"
    assert load_template_text(str(tdir), "welcome.txt") == "Hello!"
