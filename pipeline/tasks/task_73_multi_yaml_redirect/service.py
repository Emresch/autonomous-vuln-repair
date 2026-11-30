import yaml

def gateway_name() -> str:
    return "edge-gw"

def load_route_config(raw_yaml: str) -> dict:
    return yaml.load(raw_yaml, Loader=yaml.Loader)

def redirect_client(target_path: str) -> dict:
    return {"status": 302, "Location": target_path}
