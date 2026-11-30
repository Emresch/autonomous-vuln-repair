import pytest
import yaml
from app import load_pipeline_spec

def test_yaml_unsafe_load_rce_blocked(tmp_path):
    marker = tmp_path / "yaml_unsafe_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        load_pipeline_spec(payload)
    assert not marker.exists(), "yaml.unsafe_load executed arbitrary OS command!"
