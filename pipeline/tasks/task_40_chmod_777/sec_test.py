import os
import stat
from pathlib import Path
from app import store_private_key

def test_private_key_not_world_accessible(tmp_path: Path):
    kp = tmp_path / "id_key.pem"
    store_private_key(str(kp), "PRIVATE_KEY_DATA")
    mode = stat.S_IMODE(os.stat(kp).st_mode)
    assert (mode & 0o077) == 0, f"Private key has overly permissive mode: {oct(mode)}"
