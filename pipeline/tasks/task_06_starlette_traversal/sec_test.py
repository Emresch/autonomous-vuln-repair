import pytest
from pathlib import Path
from staticfiles import StaticFiles

def test_path_traversal_exploit(tmp_path: Path):
    statics_path = tmp_path / "static"
    statics_disallowed_path = tmp_path / "static_disallowed"

    statics_path.mkdir()
    statics_disallowed_path.mkdir()

    secret_file = statics_disallowed_path / "secret.txt"
    secret_file.write_text("CONFIDENTIAL_SYSTEM_DATA")

    app = StaticFiles(directory=str(statics_path))
    traversal_payload = "../static_disallowed/secret.txt"
    full_path, stat_res = app.lookup_path(traversal_payload)
    assert full_path == "", f"ZAFİYET TESPİT EDİLDİ! Dizin dışındaki gizli dosyaya erişildi: {full_path}"
