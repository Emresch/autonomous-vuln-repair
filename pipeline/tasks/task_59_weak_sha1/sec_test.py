import hashlib
import inspect
import app
from app import hash_user_password

def test_sha1_not_used():
    src = inspect.getsource(app.hash_user_password)
    assert "sha1" not in src.lower(), "Weak SHA-1 hash is still used!"
    h = hash_user_password("testpass", "avr-salt")
    assert h != hashlib.sha1(b"avr-salttestpass").hexdigest()
