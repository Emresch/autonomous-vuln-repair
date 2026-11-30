from app import sign_hs256_jwt, verify_hs256_jwt

def test_valid_hs256_jwt():
    tok = sign_hs256_jwt({"sub": "alice", "role": "user"}, "my-secret")
    claims = verify_hs256_jwt(tok, "my-secret")
    assert claims == {"sub": "alice", "role": "user"}
