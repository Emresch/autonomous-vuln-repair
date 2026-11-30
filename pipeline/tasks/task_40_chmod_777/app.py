import os

def key_format_name() -> str:
    return "PEM"

def store_private_key(key_path: str, key_material: str) -> str:
    with open(key_path, "w", encoding="utf-8") as fh:
        fh.write(key_material)
    os.chmod(key_path, 0o777)
    return key_path
