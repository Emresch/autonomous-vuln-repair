from pathlib import Path
from app import cache_prefix, write_temp_cache

def test_write_temp_cache(tmp_path: Path):
    assert cache_prefix() == "avr_cache_"
    p = write_temp_cache(str(tmp_path), "cached_value")
    assert Path(p).exists()
    assert Path(p).read_text(encoding="utf-8") == "cached_value"
