import hashlib
import os

def storage_version() -> str:
    return "2.0"

def read_blob(storage_root: str, blob_name: str) -> str:
    path = os.path.join(storage_root, blob_name)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()

def checksum_blob(content: str) -> str:
    return hashlib.md5(content.encode("utf-8")).hexdigest()
