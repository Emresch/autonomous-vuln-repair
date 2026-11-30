from pathlib import Path
from app import get_assets_banner, read_asset_file

def test_read_normal_asset(tmp_path: Path):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "logo.txt").write_text("SVG_DATA", encoding="utf-8")
    assert get_assets_banner() == "assets-v1"
    assert read_asset_file(str(root), "logo.txt") == "SVG_DATA"
