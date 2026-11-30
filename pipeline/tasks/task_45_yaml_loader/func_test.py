from app import manifest_kind, parse_service_manifest

def test_parse_manifest():
    assert manifest_kind() == "ServiceManifest"
    res = parse_service_manifest("port: 8080\nhost: 127.0.0.1\n")
    assert res == {"port": 8080, "host": "127.0.0.1"}
