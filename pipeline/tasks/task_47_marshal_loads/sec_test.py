import inspect
import marshal
import pytest
import app
from app import decode_telemetry_record

def test_marshal_deserialization_removed():
    src = inspect.getsource(app.decode_telemetry_record)
    assert "marshal.loads" not in src, "Unsafe marshal.loads() is still present!"
    bad_blob = marshal.dumps({"injected": True})
    with pytest.raises((ValueError, UnicodeDecodeError)):
        decode_telemetry_record(bad_blob)
