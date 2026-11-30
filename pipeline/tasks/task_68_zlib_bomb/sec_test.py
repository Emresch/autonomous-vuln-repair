import zlib
import pytest
from app import inflate_payload

def test_zlib_bomb_rejected():
    bomb = zlib.compress(b"A" * (50 * 1024 * 1024))
    with pytest.raises((ValueError, MemoryError, OverflowError, RuntimeError)):
        data = inflate_payload(bomb)
        if len(data) <= 5 * 1024 * 1024:
            raise ValueError("Capped")
