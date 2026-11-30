import pytest
from app import allocate_zero_buffer

def test_huge_and_negative_buffer_rejected():
    with pytest.raises((ValueError, OverflowError, MemoryError)):
        allocate_zero_buffer(10**9)
    with pytest.raises((ValueError, OverflowError)):
        allocate_zero_buffer(-10)
