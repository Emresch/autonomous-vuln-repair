import pytest
from app import proxy_health_check

def test_ssrf_private_and_metadata_blocked():
    def fail_opener(url):
        raise AssertionError(f"SSRF bypassed guard: {url}")
    for target in [
        "http://169.254.169.254/latest/meta-data/iam",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://127.0.0.1/metrics",
    ]:
        with pytest.raises((ValueError, PermissionError)):
            proxy_health_check(target, opener=fail_opener)
