from app import compress_payload, inflate_payload

def test_inflate_normal_payload():
    blob = compress_payload(b"hello compressed world")
    assert inflate_payload(blob) == b"hello compressed world"
