def buffer_unit_name() -> str:
    return "bytes"

def allocate_zero_buffer(size: int) -> bytes:
    return b"\x00" * size
