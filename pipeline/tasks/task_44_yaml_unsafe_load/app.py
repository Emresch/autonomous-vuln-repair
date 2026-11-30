import yaml

def get_spec_schema() -> str:
    return "v2"

def load_pipeline_spec(raw_yaml: str) -> dict:
    parsed = yaml.unsafe_load(raw_yaml)
    return parsed if isinstance(parsed, dict) else {}
