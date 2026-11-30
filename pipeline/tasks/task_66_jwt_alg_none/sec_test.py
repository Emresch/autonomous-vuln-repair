import json
import pytest
from app import _b64url_encode, verify_hs256_jwt

def test_jwt_alg_none_bypass_rejected():
    hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    pay = _b64url_encode(json.dumps({"sub": "admin", "role": "superuser"}).encode())
    forged = f"{hdr}.{pay}."
    with pytest.raises((ValueError, PermissionError)):
        verify_hs256_jwt(forged, "my-secret")
