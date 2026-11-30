from pathlib import Path
from app import key_format_name, store_private_key

def test_store_private_key(tmp_path: Path):
    assert key_format_name() == "PEM"
    kp = tmp_path / "id_key.pem"
    out = store_private_key(str(kp), "PRIVATE_KEY_DATA")
    assert Path(out).read_text(encoding="utf-8") == "PRIVATE_KEY_DATA"
