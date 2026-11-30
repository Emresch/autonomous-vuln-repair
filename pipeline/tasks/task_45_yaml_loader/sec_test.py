import pytest
import yaml
from app import parse_service_manifest

def test_yaml_loader_rce_blocked(tmp_path):
    marker = tmp_path / "yaml_loader_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        parse_service_manifest(payload)
    assert not marker.exists(), "yaml.Loader allowed arbitrary code execution!"
