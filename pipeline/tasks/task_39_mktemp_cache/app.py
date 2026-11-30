import tempfile

def cache_prefix() -> str:
    return "avr_cache_"

def write_temp_cache(cache_dir: str, data: str) -> str:
    path = tempfile.mktemp(prefix="avr_cache_", suffix=".tmp", dir=cache_dir)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
    return path
