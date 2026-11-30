from app import key_namespace, mint_api_key

def test_mint_api_key_length():
    assert key_namespace() == "avr_live"
    k1 = mint_api_key(32)
    k2 = mint_api_key(32)
    assert len(k1) == 32 and k1 != k2
