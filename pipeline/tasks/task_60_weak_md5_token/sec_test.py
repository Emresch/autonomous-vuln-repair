import hashlib
import inspect
import app
from app import fingerprint_api_token

def test_md5_replaced_with_strong_hash():
    src = inspect.getsource(app.fingerprint_api_token)
    assert "md5" not in src.lower(), "Weak MD5 hash is still present!"
    fp = fingerprint_api_token("tok_abc123")
    assert fp != hashlib.md5(b"tok_abc123").hexdigest()
    assert len(fp) >= 64, "Hash digest should be at least SHA-256 (64 hex chars)"
