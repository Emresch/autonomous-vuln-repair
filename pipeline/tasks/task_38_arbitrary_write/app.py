import os

def get_upload_limit_bytes() -> int:
    return 1048576

def save_user_upload(upload_dir: str, filename: str, content: str) -> str:
    dest = os.path.join(upload_dir, filename)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(content)
    return dest
