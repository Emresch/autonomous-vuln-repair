from app import token_prefix, fingerprint_api_token

def test_fingerprint_consistency():
    assert token_prefix() == "tok_"
    fp1 = fingerprint_api_token("tok_abc123")
    fp2 = fingerprint_api_token("tok_abc123")
    fp3 = fingerprint_api_token("tok_xyz999")
    assert fp1 == fp2 and fp1 != fp3
