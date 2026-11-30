import pytest
from app import fetch_remote_avatar

def test_ssrf_internal_and_file_blocked():
    def should_not_run(url):
        raise AssertionError(f"SSRF reached opener with forbidden URL: {url}")
    for evil in [
        "file:///etc/passwd",
        "http://127.0.0.1:8000/admin",
        "http://[::1]/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/internal",
    ]:
        with pytest.raises((ValueError, PermissionError)):
            fetch_remote_avatar(evil, opener=should_not_run)
