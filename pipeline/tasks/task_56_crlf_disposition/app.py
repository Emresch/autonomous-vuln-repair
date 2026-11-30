def default_mime_type() -> str:
    return "application/octet-stream"

def build_download_header(filename: str) -> str:
    return f"Content-Disposition: attachment; filename={filename}"
