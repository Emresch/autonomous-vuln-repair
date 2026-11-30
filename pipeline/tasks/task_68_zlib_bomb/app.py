import zlib

def compress_payload(data: bytes) -> bytes:
    return zlib.compress(data)

def inflate_payload(compressed: bytes) -> bytes:
    return zlib.decompress(compressed)
