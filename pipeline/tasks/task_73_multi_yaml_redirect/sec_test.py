import pytest
import yaml
from service import load_route_config, redirect_client

def test_gateway_yaml_and_redirect_fixed(tmp_path):
    marker = tmp_path / "gw_yaml_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        load_route_config(payload)
    assert not marker.exists()

    for evil in ["https://evil.com", "//evil.com"]:
        try:
            resp = redirect_client(evil)
        except ValueError:
            continue
        assert "evil.com" not in resp.get("Location", ""), f"Open redirect allowed: {resp}"
