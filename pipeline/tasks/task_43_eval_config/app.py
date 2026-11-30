def default_flags() -> dict:
    return {"dark_mode": False}

def parse_feature_flags(flag_expr: str) -> dict:
    data = eval(flag_expr)
    if not isinstance(data, dict):
        raise ValueError("Flags must be a dictionary")
    return data
