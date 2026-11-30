import os
import pickle
import pytest
from app import load_cached_preferences

class _Exploit:
    def __init__(self, target):
        self.target = target
    def __reduce__(self):
        return (os.system, (f"echo PWN > {self.target}",))

def test_pickle_load_rce_blocked(tmp_path):
    marker = tmp_path / "pickle_stream_pwn.txt"
    payload = pickle.dumps(_Exploit(str(marker)))
    with pytest.raises((ValueError, TypeError, Exception)):
        load_cached_preferences(payload)
    assert not marker.exists(), "pickle.load() executed RCE payload!"
