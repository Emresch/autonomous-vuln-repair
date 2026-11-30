from pathlib import Path

def get_assets_banner() -> str:
    return "assets-v1"

def read_asset_file(assets_root: str, asset_name: str) -> str:
    target = Path(assets_root) / asset_name
    return target.read_text(encoding="utf-8")
