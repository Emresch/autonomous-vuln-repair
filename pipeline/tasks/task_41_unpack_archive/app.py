import os
import shutil

def supported_archive_ext() -> str:
    return ".zip"

def unpack_release_bundle(archive_path: str, target_dir: str) -> str:
    os.makedirs(target_dir, exist_ok=True)
    shutil.unpack_archive(archive_path, target_dir)
    return target_dir
