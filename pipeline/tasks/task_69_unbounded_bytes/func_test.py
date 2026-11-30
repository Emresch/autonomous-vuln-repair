from app import buffer_unit_name, allocate_zero_buffer

def test_allocate_small_buffer():
    assert buffer_unit_name() == "bytes"
    buf = allocate_zero_buffer(16)
    assert len(buf) == 16 and buf == b"\x00" * 16
