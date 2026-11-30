from app import get_spec_schema, load_pipeline_spec

def test_load_valid_yaml_spec():
    assert get_spec_schema() == "v2"
    spec = load_pipeline_spec("name: build\nretries: 3\n")
    assert spec == {"name": "build", "retries": 3}
