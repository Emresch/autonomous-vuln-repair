from service import encode_session_blob, decode_session_blob, verify_broker_token

def test_broker_normal():
    blob = encode_session_blob({"uid": 7})
    assert decode_session_blob(blob) == {"uid": 7}
    assert verify_broker_token("tok1", "tok1") is True
    assert verify_broker_token("tok1", "tok2") is False
