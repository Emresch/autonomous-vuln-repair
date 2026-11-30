import os
import zipfile
from typing import List

def list_zip_entries(zip_path: str) -> List[str]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        return zf.namelist()

def extract_zip_bundle(zip_path: str, dest_dir: str) -> None:
    os.makedirs(dest_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest_dir)
