import yaml

def manifest_kind() -> str:
    return "ServiceManifest"

def parse_service_manifest(yaml_content: str) -> dict:
    return yaml.load(yaml_content, Loader=yaml.Loader)
