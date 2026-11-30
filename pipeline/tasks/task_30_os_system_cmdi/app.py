import os
from pathlib import Path

def is_safe_extension(filename: str) -> bool:
    return filename.endswith(".marker")

def touch_marker_file(work_dir: str, marker_name: str) -> int:
    target = os.path.join(work_dir, marker_name)
    return os.system(f"touch {target}")
