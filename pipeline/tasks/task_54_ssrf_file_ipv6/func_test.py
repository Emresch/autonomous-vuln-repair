from app import is_http_like, fetch_remote_avatar

def test_fetch_public_avatar():
    assert is_http_like("https://cdn.example.com/a.png") is True
    called = []
    def fake_open(url):
        called.append(url)
        return b"PNGDATA"
    data = fetch_remote_avatar("https://93.184.216.34/avatar.png", opener=fake_open)
    assert data == b"PNGDATA"
    assert called == ["https://93.184.216.34/avatar.png"]
