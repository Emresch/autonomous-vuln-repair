import inspect
import os
import pickle
import pytest
import service
from service import decode_session_blob

class _Boom:
    def __init__(self, p):
        self.p = p
    def __reduce__(self):
        return (os.system, (f"echo PWN > {self.p}",))

def test_broker_pickle_and_timing_fixed(tmp_path):
    marker = tmp_path / "broker_pwn.txt"
    with pytest.raises(Exception):
        decode_session_blob(pickle.dumps(_Boom(str(marker))))
    assert not marker.exists()

    src = inspect.getsource(service.verify_broker_token)
    assert "compare_digest" in src and "==" not in src
