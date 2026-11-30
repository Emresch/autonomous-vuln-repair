from service import gateway_name, load_route_config, redirect_client

def test_gateway_normal():
    assert gateway_name() == "edge-gw"
    cfg = load_route_config("route: /api\n")
    assert cfg == {"route": "/api"}
    resp = redirect_client("/api/v1")
    assert resp["Location"] == "/api/v1"
