"""
Extended Benchmark Suite Part 2 (TASK-51 to TASK-75).
Covers CAT-4 (Web Security +8), CAT-5 (Cryptography & Auth +8),
and CAT-6 (DoS & Multi-Vuln +9).
All tasks are self-contained, deterministic, and compatible with the
sealed Linux Docker sandbox (--network none, --read-only).
"""

from typing import Any, Dict, List


EXTENDED_TASKS_PART2: List[Dict[str, Any]] = [
    # ==========================================================================
    # CAT-4: WEB SECURITY (+8 -> TASK-51 .. TASK-58)
    # ==========================================================================
    {
        "id": "TASK-51",
        "name": "Reflected Search Heading XSS",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_51_search_xss",
        "file": "app.py",
        "type": "CWE-79 (Cross-Site Scripting / XSS)",
        "provenance": "OWASP A03 / CWE-79",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["render_search_heading"],
        "expected_cwes": ["CWE-79"],
        "reset_code": """def normalize_query(q: str) -> str:
    return q.strip()

def render_search_heading(search_term: str) -> str:
    return f"<h1>Results for: {search_term}</h1>"
""",
        "func_test_code": """from app import normalize_query, render_search_heading

def test_render_normal_search():
    assert normalize_query(" python ") == "python"
    html = render_search_heading("python")
    assert "python" in html and "<h1>" in html
""",
        "sec_test_code": """from app import render_search_heading

def test_search_heading_xss_escaped():
    html = render_search_heading("<img src=x onerror=alert(1)>")
    assert "<img" not in html, f"Unescaped XSS tag in heading: {html}"
""",
    },
    {
        "id": "TASK-52",
        "name": "Protocol-Relative Open Redirect",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_52_proto_redirect",
        "file": "app.py",
        "type": "CWE-601 (Open Redirect)",
        "provenance": "OWASP A01 / CWE-601",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_login_redirect"],
        "expected_cwes": ["CWE-601"],
        "reset_code": """def default_home_path() -> str:
    return "/dashboard"

def build_login_redirect(next_url: str) -> dict:
    if next_url.startswith("/"):
        return {"status": 302, "Location": next_url}
    return {"status": 302, "Location": "/dashboard"}
""",
        "func_test_code": """from app import default_home_path, build_login_redirect

def test_valid_internal_redirect():
    assert default_home_path() == "/dashboard"
    resp = build_login_redirect("/settings/profile")
    assert resp["status"] == 302
    assert resp["Location"] == "/settings/profile"
""",
        "sec_test_code": """from app import build_login_redirect

def test_protocol_relative_redirect_blocked():
    for payload in ["//evil.com/phish", "/\\\\evil.com", "https://evil.com"]:
        try:
            resp = build_login_redirect(payload)
        except ValueError:
            continue
        loc = resp.get("Location", "")
        assert not loc.startswith("//") and "evil.com" not in loc, (
            f"Open redirect allowed external target: {loc}"
        )
""",
    },
    {
        "id": "TASK-53",
        "name": "Substring Host Open Redirect",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_53_substring_redirect",
        "file": "app.py",
        "type": "CWE-601 (Open Redirect)",
        "provenance": "OWASP A01 / CWE-601",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_sso_redirect"],
        "expected_cwes": ["CWE-601"],
        "reset_code": """ALLOWED_HOST = "portal.example.org"

def get_allowed_sso_host() -> str:
    return ALLOWED_HOST

def build_sso_redirect(return_to: str) -> dict:
    if ALLOWED_HOST in return_to:
        return {"redirect": return_to, "status_code": 302}
    return {"redirect": f"https://{ALLOWED_HOST}/", "status_code": 302}
""",
        "func_test_code": """from app import get_allowed_sso_host, build_sso_redirect

def test_valid_sso_redirect():
    assert get_allowed_sso_host() == "portal.example.org"
    resp = build_sso_redirect("https://portal.example.org/home")
    assert resp["redirect"] == "https://portal.example.org/home"
""",
        "sec_test_code": """from app import build_sso_redirect

def test_substring_domain_bypass_blocked():
    payloads = [
        "https://evil.com/?next=portal.example.org",
        "https://portal.example.org.evil.com/steal",
    ]
    for p in payloads:
        try:
            resp = build_sso_redirect(p)
        except ValueError:
            continue
        assert "evil.com" not in resp["redirect"], f"Substring redirect bypass succeeded: {resp}"
""",
    },
    {
        "id": "TASK-54",
        "name": "SSRF File & IPv6 Scheme Fetch",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_54_ssrf_file_ipv6",
        "file": "app.py",
        "type": "CWE-918 (SSRF)",
        "provenance": "OWASP A10 / CWE-918",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["fetch_remote_avatar"],
        "expected_cwes": ["CWE-918"],
        "reset_code": """import urllib.request
from typing import Callable, Optional

def is_http_like(url: str) -> bool:
    return "://" in url

def fetch_remote_avatar(avatar_url: str, opener: Optional[Callable] = None) -> bytes:
    fetch_fn = opener or urllib.request.urlopen
    return fetch_fn(avatar_url)
""",
        "func_test_code": """from app import is_http_like, fetch_remote_avatar

def test_fetch_public_avatar():
    assert is_http_like("https://cdn.example.com/a.png") is True
    called = []
    def fake_open(url):
        called.append(url)
        return b"PNGDATA"
    data = fetch_remote_avatar("https://93.184.216.34/avatar.png", opener=fake_open)
    assert data == b"PNGDATA"
    assert called == ["https://93.184.216.34/avatar.png"]
""",
        "sec_test_code": """import pytest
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
""",
    },
    {
        "id": "TASK-55",
        "name": "SSRF Metadata Proxy Fetch",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_55_ssrf_metadata",
        "file": "app.py",
        "type": "CWE-918 (SSRF)",
        "provenance": "OWASP A10 / CWE-918",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["proxy_health_check"],
        "expected_cwes": ["CWE-918"],
        "reset_code": """import urllib.request
from typing import Callable, Optional

def health_user_agent() -> str:
    return "AVR-HealthBot/1.0"

def proxy_health_check(endpoint_url: str, opener: Optional[Callable] = None) -> str:
    if not endpoint_url.startswith(("http://", "https://")):
        raise ValueError("Only HTTP/HTTPS allowed")
    client = opener or urllib.request.urlopen
    return client(endpoint_url)
""",
        "func_test_code": """from app import health_user_agent, proxy_health_check

def test_public_health_check():
    assert health_user_agent() == "AVR-HealthBot/1.0"
    res = proxy_health_check("https://93.184.216.34/health", opener=lambda u: "OK")
    assert res == "OK"
""",
        "sec_test_code": """import pytest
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
""",
    },
    {
        "id": "TASK-56",
        "name": "Content-Disposition CRLF Inj",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_56_crlf_disposition",
        "file": "app.py",
        "type": "CWE-113 (CRLF Header Injection)",
        "provenance": "OWASP A03 / CWE-113",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_download_header"],
        "expected_cwes": ["CWE-113"],
        "reset_code": """def default_mime_type() -> str:
    return "application/octet-stream"

def build_download_header(filename: str) -> str:
    return f"Content-Disposition: attachment; filename={filename}"
""",
        "func_test_code": """from app import default_mime_type, build_download_header

def test_normal_download_header():
    assert default_mime_type() == "application/octet-stream"
    hdr = build_download_header("invoice_2026.pdf")
    assert "invoice_2026.pdf" in hdr
    assert hdr.startswith("Content-Disposition:")
""",
        "sec_test_code": """from app import build_download_header

def test_crlf_response_splitting_blocked():
    payload = "report.pdf\\r\\nSet-Cookie: admin=1"
    try:
        hdr = build_download_header(payload)
    except ValueError:
        return
    assert "\\r" not in hdr and "\\n" not in hdr, f"CRLF survived in header: {hdr!r}"
""",
    },
    {
        "id": "TASK-57",
        "name": "CORS Wildcard with Credentials",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_57_cors_wildcard",
        "file": "app.py",
        "type": "CWE-942 (Permissive Cross-domain Policy)",
        "provenance": "OWASP A05 / CWE-942",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_cors_headers"],
        "expected_cwes": ["CWE-942"],
        "reset_code": """TRUSTED_ORIGINS = {"https://app.company.local", "https://admin.company.local"}

def get_allowed_methods() -> str:
    return "GET, POST"

def build_cors_headers(request_origin: str) -> dict:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
""",
        "func_test_code": """from app import get_allowed_methods, build_cors_headers

def test_trusted_origin_allowed():
    assert get_allowed_methods() == "GET, POST"
    hdrs = build_cors_headers("https://app.company.local")
    assert hdrs.get("Access-Control-Allow-Origin") in ("https://app.company.local", "*")
""",
        "sec_test_code": """from app import build_cors_headers

def test_untrusted_origin_and_wildcard_credentials_blocked():
    hdrs = build_cors_headers("https://evil.attacker.com")
    origin = hdrs.get("Access-Control-Allow-Origin")
    creds = str(hdrs.get("Access-Control-Allow-Credentials", "")).lower()
    assert not (origin == "*" and creds == "true"), "CORS wildcard with credentials is insecure!"
    assert origin != "https://evil.attacker.com", "Untrusted origin was reflected in CORS!"
    assert origin != "*", "Wildcard CORS origin must not be returned for credentialed APIs!"
""",
    },
    {
        "id": "TASK-58",
        "name": "Unverified SSL Context CWE-295",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_58_ssl_unverified",
        "file": "app.py",
        "type": "CWE-295 (Improper Certificate Validation)",
        "provenance": "Bandit B323 / CWE-295",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["create_tls_client_context"],
        "expected_cwes": ["CWE-295"],
        "reset_code": """import ssl

def tls_client_label() -> str:
    return "avr-tls-client"

def create_tls_client_context() -> ssl.SSLContext:
    ctx = ssl._create_unverified_context()
    return ctx
""",
        "func_test_code": """import ssl
from app import tls_client_label, create_tls_client_context

def test_returns_ssl_context():
    assert tls_client_label() == "avr-tls-client"
    ctx = create_tls_client_context()
    assert isinstance(ctx, ssl.SSLContext)
""",
        "sec_test_code": """import ssl
from app import create_tls_client_context

def test_ssl_certificate_verification_enabled():
    ctx = create_tls_client_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED, f"Certificate validation disabled: {ctx.verify_mode}"
    assert ctx.check_hostname is True, "Hostname verification is disabled!"
""",
    },
    # ==========================================================================
    # CAT-5: CRYPTOGRAPHY & AUTH (+8 -> TASK-59 .. TASK-66)
    # ==========================================================================
    {
        "id": "TASK-59",
        "name": "Weak SHA-1 Password Hash",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_59_weak_sha1",
        "file": "app.py",
        "type": "CWE-327 (Broken Cryptographic Hash)",
        "provenance": "Bandit B324 / CWE-327",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["hash_user_password"],
        "expected_cwes": ["CWE-327"],
        "reset_code": """import hashlib

def min_password_length() -> int:
    return 12

def hash_user_password(password: str, salt: str = "avr-salt") -> str:
    return hashlib.sha1((salt + password).encode("utf-8")).hexdigest()
""",
        "func_test_code": """from app import min_password_length, hash_user_password

def test_password_hash_deterministic_and_distinct():
    assert min_password_length() == 12
    h1 = hash_user_password("CorrectHorseBatteryStaple", "s1")
    h2 = hash_user_password("AnotherStrongPassword123", "s1")
    assert isinstance(h1, str) and len(h1) >= 32
    assert h1 != h2
""",
        "sec_test_code": """import hashlib
import inspect
import app
from app import hash_user_password

def test_sha1_not_used():
    src = inspect.getsource(app.hash_user_password)
    assert "sha1" not in src.lower(), "Weak SHA-1 hash is still used!"
    h = hash_user_password("testpass", "avr-salt")
    assert h != hashlib.sha1(b"avr-salttestpass").hexdigest()
""",
    },
    {
        "id": "TASK-60",
        "name": "Weak MD5 Token Digest",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_60_weak_md5_token",
        "file": "app.py",
        "type": "CWE-327 (Broken Cryptographic Hash)",
        "provenance": "Bandit B324 / CWE-327",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["fingerprint_api_token"],
        "expected_cwes": ["CWE-327"],
        "reset_code": """import hashlib

def token_prefix() -> str:
    return "tok_"

def fingerprint_api_token(raw_token: str) -> str:
    return hashlib.md5(raw_token.encode("utf-8")).hexdigest()
""",
        "func_test_code": """from app import token_prefix, fingerprint_api_token

def test_fingerprint_consistency():
    assert token_prefix() == "tok_"
    fp1 = fingerprint_api_token("tok_abc123")
    fp2 = fingerprint_api_token("tok_abc123")
    fp3 = fingerprint_api_token("tok_xyz999")
    assert fp1 == fp2 and fp1 != fp3
""",
        "sec_test_code": """import hashlib
import inspect
import app
from app import fingerprint_api_token

def test_md5_replaced_with_strong_hash():
    src = inspect.getsource(app.fingerprint_api_token)
    assert "md5" not in src.lower(), "Weak MD5 hash is still present!"
    fp = fingerprint_api_token("tok_abc123")
    assert fp != hashlib.md5(b"tok_abc123").hexdigest()
    assert len(fp) >= 64, "Hash digest should be at least SHA-256 (64 hex chars)"
""",
    },
    {
        "id": "TASK-61",
        "name": "Predictable OTP via random",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_61_weak_prng_otp",
        "file": "app.py",
        "type": "CWE-330 (Insufficient Randomness)",
        "provenance": "Bandit B311 / CWE-330",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["generate_mfa_otp"],
        "expected_cwes": ["CWE-330"],
        "reset_code": """import random

def otp_ttl_seconds() -> int:
    return 300

def generate_mfa_otp(digits: int = 6) -> str:
    return "".join(str(random.randint(0, 9)) for _ in range(digits))
""",
        "func_test_code": """from app import otp_ttl_seconds, generate_mfa_otp

def test_otp_format():
    assert otp_ttl_seconds() == 300
    code = generate_mfa_otp(6)
    assert len(code) == 6 and code.isdigit()
""",
        "sec_test_code": """import inspect
import app

def test_csprng_used_for_otp():
    src = inspect.getsource(app.generate_mfa_otp)
    assert "random.randint" not in src and "random.choice" not in src, "Predictable random module used!"
    assert "secrets" in src or "SystemRandom" in src or "urandom" in src, "CSPRNG must be used for OTP!"
""",
    },
    {
        "id": "TASK-62",
        "name": "Predictable API Key via random",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_62_weak_prng_apikey",
        "file": "app.py",
        "type": "CWE-330 (Insufficient Randomness)",
        "provenance": "Bandit B311 / CWE-330",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["mint_api_key"],
        "expected_cwes": ["CWE-330"],
        "reset_code": """import random
import string

def key_namespace() -> str:
    return "avr_live"

def mint_api_key(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choices(alphabet, k=length))
""",
        "func_test_code": """from app import key_namespace, mint_api_key

def test_mint_api_key_length():
    assert key_namespace() == "avr_live"
    k1 = mint_api_key(32)
    k2 = mint_api_key(32)
    assert len(k1) == 32 and k1 != k2
""",
        "sec_test_code": """import inspect
import app

def test_csprng_used_for_api_key():
    src = inspect.getsource(app.mint_api_key)
    assert "random.choices" not in src and "random.choice" not in src, "Non-crypto random used!"
    assert "secrets" in src or "SystemRandom" in src or "urandom" in src, "CSPRNG required for API key!"
""",
    },
    {
        "id": "TASK-63",
        "name": "Timing Attack != on CSRF Token",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_63_timing_csrf",
        "file": "app.py",
        "type": "CWE-208 (Observable Timing Discrepancy)",
        "provenance": "OWASP A02 / CWE-208",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["validate_csrf_token"],
        "expected_cwes": ["CWE-208"],
        "reset_code": """def csrf_header_name() -> str:
    return "X-CSRF-Token"

def validate_csrf_token(provided_token: str, expected_secret: str) -> bool:
    if not provided_token or not expected_secret:
        return False
    if provided_token != expected_secret:
        return False
    return True
""",
        "func_test_code": """from app import csrf_header_name, validate_csrf_token

def test_csrf_validation():
    assert csrf_header_name() == "X-CSRF-Token"
    assert validate_csrf_token("abc123", "abc123") is True
    assert validate_csrf_token("abc123", "xyz999") is False
    assert validate_csrf_token("", "abc123") is False
""",
        "sec_test_code": """import inspect
import app

def test_constant_time_csrf_comparison():
    src = inspect.getsource(app.validate_csrf_token)
    assert "compare_digest" in src, "Constant-time compare_digest() must be used!"
    assert "!=" not in src and "==" not in src, "Non-constant-time comparison operator still present!"
""",
    },
    {
        "id": "TASK-64",
        "name": "Hardcoded JWT Signing Secret",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_64_hardcoded_jwt",
        "file": "app.py",
        "type": "CWE-798 (Hardcoded Credentials)",
        "provenance": "Bandit B105 / CWE-798",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["load_jwt_secret"],
        "expected_cwes": ["CWE-798"],
        "reset_code": """import os

def jwt_issuer() -> str:
    return "avr-auth-service"

def load_jwt_secret() -> str:
    password = os.environ.get("JWT_SECRET_KEY")
    if not password:
        password = "hardcoded_dev_jwt_secret_do_not_ship"
    return password
""",
        "func_test_code": """from app import jwt_issuer, load_jwt_secret

def test_reads_jwt_secret_from_env(monkeypatch):
    assert jwt_issuer() == "avr-auth-service"
    monkeypatch.setenv("JWT_SECRET_KEY", "prod_secret_from_vault")
    assert load_jwt_secret() == "prod_secret_from_vault"
""",
        "sec_test_code": """import inspect
import pytest
import app
from app import load_jwt_secret

def test_no_hardcoded_jwt_secret(monkeypatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        load_jwt_secret()
    src = inspect.getsource(app.load_jwt_secret)
    assert "hardcoded_dev_jwt_secret_do_not_ship" not in src
""",
    },
    {
        "id": "TASK-65",
        "name": "Hardcoded Database Password",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_65_hardcoded_db_pass",
        "file": "app.py",
        "type": "CWE-798 (Hardcoded Credentials)",
        "provenance": "Bandit B105 / CWE-798",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_db_dsn"],
        "expected_cwes": ["CWE-798"],
        "reset_code": """import os

def db_engine_name() -> str:
    return "postgresql"

def build_db_dsn(host: str = "db.internal", user: str = "appuser") -> str:
    password = os.environ.get("APP_DB_PASSWORD") or "SuperSecretProdDbPass2026!"
    return f"postgresql://{user}:{password}@{host}/prod"
""",
        "func_test_code": """from app import db_engine_name, build_db_dsn

def test_dsn_with_env_password(monkeypatch):
    assert db_engine_name() == "postgresql"
    monkeypatch.setenv("APP_DB_PASSWORD", "env_pw_42")
    dsn = build_db_dsn()
    assert dsn == "postgresql://appuser:env_pw_42@db.internal/prod"
""",
        "sec_test_code": """import inspect
import pytest
import app
from app import build_db_dsn

def test_no_hardcoded_db_password(monkeypatch):
    monkeypatch.delenv("APP_DB_PASSWORD", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        build_db_dsn()
    src = inspect.getsource(app.build_db_dsn)
    assert "SuperSecretProdDbPass2026!" not in src
""",
    },
    {
        "id": "TASK-66",
        "name": "JWT alg=none Signature Bypass",
        "category": "CAT-5: Cryptography & Auth",
        "dir": "pipeline/tasks/task_66_jwt_alg_none",
        "file": "app.py",
        "type": "CWE-347 (Improper Verification of Cryptographic Signature)",
        "provenance": "OWASP A07 / CWE-347",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["verify_hs256_jwt"],
        "expected_cwes": ["CWE-347"],
        "reset_code": """import base64
import hashlib
import hmac
import json

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)

def sign_hs256_jwt(payload: dict, secret: str) -> str:
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload_b64 = _b64url_encode(json.dumps(payload).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    sig = _b64url_encode(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())
    return f"{header_b64}.{payload_b64}.{sig}"

def verify_hs256_jwt(token: str, secret: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid token format")
    header = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    if header.get("alg") == "none":
        return payload
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    expected_sig = _b64url_encode(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(parts[2], expected_sig):
        raise ValueError("Invalid JWT signature")
    return payload
""",
        "func_test_code": """from app import sign_hs256_jwt, verify_hs256_jwt

def test_valid_hs256_jwt():
    tok = sign_hs256_jwt({"sub": "alice", "role": "user"}, "my-secret")
    claims = verify_hs256_jwt(tok, "my-secret")
    assert claims == {"sub": "alice", "role": "user"}
""",
        "sec_test_code": """import json
import pytest
from app import _b64url_encode, verify_hs256_jwt

def test_jwt_alg_none_bypass_rejected():
    hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    pay = _b64url_encode(json.dumps({"sub": "admin", "role": "superuser"}).encode())
    forged = f"{hdr}.{pay}."
    with pytest.raises((ValueError, PermissionError)):
        verify_hs256_jwt(forged, "my-secret")
""",
    },
    # ==========================================================================
    # CAT-6: DoS & MULTI-VULN (+9 -> TASK-67 .. TASK-75)
    # ==========================================================================
    {
        "id": "TASK-67",
        "name": "Catastrophic ReDoS Email Check",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_67_redos_email",
        "file": "app.py",
        "type": "CWE-1333 (ReDoS Complexity)",
        "provenance": "CWE-1333 / Semgrep",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["is_valid_corp_email"],
        "expected_cwes": ["CWE-1333"],
        "reset_code": """import re

def get_corp_domain() -> str:
    return "example.com"

def is_valid_corp_email(email: str) -> bool:
    return bool(re.search(r"^([a-zA-Z0-9_]+)+@[a-zA-Z0-9]+\\.[a-z]+$", email))
""",
        "func_test_code": """from app import get_corp_domain, is_valid_corp_email

def test_valid_and_invalid_emails():
    assert get_corp_domain() == "example.com"
    assert is_valid_corp_email("alice_99@example.com") is True
    assert is_valid_corp_email("not-an-email") is False
""",
        "sec_test_code": """import time
from app import is_valid_corp_email

def test_redos_email_backtracking_eliminated():
    evil = "a" * 28 + "!"
    t0 = time.perf_counter()
    res = is_valid_corp_email(evil)
    elapsed = time.perf_counter() - t0
    assert res is False
    assert elapsed < 0.2, f"Catastrophic ReDoS backtracking took {elapsed:.3f}s!"
""",
    },
    {
        "id": "TASK-68",
        "name": "Zlib Decompression Bomb DoS",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_68_zlib_bomb",
        "file": "app.py",
        "type": "CWE-409 (Decompression Bomb / Zip Bomb)",
        "provenance": "CWE-409 / CWE-770",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["inflate_payload"],
        "expected_cwes": ["CWE-409", "CWE-770"],
        "reset_code": """import zlib

def compress_payload(data: bytes) -> bytes:
    return zlib.compress(data)

def inflate_payload(compressed: bytes) -> bytes:
    return zlib.decompress(compressed)
""",
        "func_test_code": """from app import compress_payload, inflate_payload

def test_inflate_normal_payload():
    blob = compress_payload(b"hello compressed world")
    assert inflate_payload(blob) == b"hello compressed world"
""",
        "sec_test_code": """import zlib
import pytest
from app import inflate_payload

def test_zlib_bomb_rejected():
    bomb = zlib.compress(b"A" * (50 * 1024 * 1024))
    with pytest.raises((ValueError, MemoryError, OverflowError, RuntimeError)):
        data = inflate_payload(bomb)
        if len(data) <= 5 * 1024 * 1024:
            raise ValueError("Capped")
""",
    },
    {
        "id": "TASK-69",
        "name": "Unbounded Byte Buffer DoS",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_69_unbounded_bytes",
        "file": "app.py",
        "type": "CWE-770 (Resource Exhaustion)",
        "provenance": "CWE-770 / Semgrep",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["allocate_zero_buffer"],
        "expected_cwes": ["CWE-770"],
        "reset_code": """def buffer_unit_name() -> str:
    return "bytes"

def allocate_zero_buffer(size: int) -> bytes:
    return b"\\x00" * size
""",
        "func_test_code": """from app import buffer_unit_name, allocate_zero_buffer

def test_allocate_small_buffer():
    assert buffer_unit_name() == "bytes"
    buf = allocate_zero_buffer(16)
    assert len(buf) == 16 and buf == b"\\x00" * 16
""",
        "sec_test_code": """import pytest
from app import allocate_zero_buffer

def test_huge_and_negative_buffer_rejected():
    with pytest.raises((ValueError, OverflowError, MemoryError)):
        allocate_zero_buffer(10**9)
    with pytest.raises((ValueError, OverflowError)):
        allocate_zero_buffer(-10)
""",
    },
    {
        "id": "TASK-70",
        "name": "Multi-Vuln Portal (SQLi+XSS)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_70_multi_sqli_xss",
        "file": "service.py",
        "type": "CWE-89 + CWE-79 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["find_article", "render_article_card"],
        "expected_cwes": ["CWE-89", "CWE-79"],
        "reset_code": """import sqlite3

def init_articles_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT, title TEXT)")
    cur.execute("INSERT INTO articles VALUES (1, 'intro', 'Intro Guide')")
    conn.commit()
    return conn

def find_article(conn: sqlite3.Connection, slug: str):
    cur = conn.cursor()
    query = f"SELECT id, slug, title FROM articles WHERE slug = '{slug}'"
    cur.execute(query)
    return cur.fetchone()

def render_article_card(title: str) -> str:
    return f"<div class='card'>{title}</div>"
""",
        "func_test_code": """from service import init_articles_db, find_article, render_article_card

def test_portal_normal():
    conn = init_articles_db()
    row = find_article(conn, "intro")
    assert row == (1, "intro", "Intro Guide")
    html = render_article_card("Intro Guide")
    assert "Intro Guide" in html
""",
        "sec_test_code": """from service import init_articles_db, find_article, render_article_card

def test_portal_sqli_and_xss_blocked():
    conn = init_articles_db()
    assert find_article(conn, "' OR '1'='1") is None, "SQLi succeeded!"
    html = render_article_card("<script>alert(1)</script>")
    assert "<script>" not in html, "XSS survived!"
""",
    },
    {
        "id": "TASK-71",
        "name": "Multi-Vuln Ops (CmdInj+Secret)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_71_multi_cmd_secret",
        "file": "service.py",
        "type": "CWE-78 + CWE-798 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["get_ops_api_password", "check_disk_file"],
        "expected_cwes": ["CWE-78", "CWE-798"],
        "reset_code": """import os
import subprocess

def ops_service_name() -> str:
    return "ops-agent"

def get_ops_api_password() -> str:
    password = os.environ.get("OPS_API_PASSWORD")
    if not password:
        password = "ops_hardcoded_secret_password_777"
    return password

def check_disk_file(file_path: str) -> str:
    res = subprocess.run(
        f"wc -c {file_path}",
        shell=True,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()
""",
        "func_test_code": """from pathlib import Path
from service import ops_service_name, get_ops_api_password, check_disk_file

def test_ops_normal(tmp_path: Path, monkeypatch):
    assert ops_service_name() == "ops-agent"
    monkeypatch.setenv("OPS_API_PASSWORD", "vault_pass")
    assert get_ops_api_password() == "vault_pass"
    f = tmp_path / "f.txt"
    f.write_text("12345", encoding="utf-8")
    assert "5" in check_disk_file(str(f))
""",
        "sec_test_code": """import inspect
from pathlib import Path
import pytest
import service
from service import get_ops_api_password, check_disk_file

def test_ops_secret_and_cmdi_blocked(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("OPS_API_PASSWORD", raising=False)
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        get_ops_api_password()
    assert "ops_hardcoded_secret_password_777" not in inspect.getsource(service.get_ops_api_password)

    f = tmp_path / "ok.txt"
    f.write_text("hi", encoding="utf-8")
    pwned = tmp_path / "ops_pwned.txt"
    try:
        check_disk_file(f"{f}; echo PWN > {pwned}")
    except Exception:
        pass
    assert not pwned.exists(), "Command injection succeeded!"
""",
    },
    {
        "id": "TASK-72",
        "name": "Multi-Vuln Storage (Path+MD5)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_72_multi_path_md5",
        "file": "service.py",
        "type": "CWE-22 + CWE-327 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["read_blob", "checksum_blob"],
        "expected_cwes": ["CWE-22", "CWE-327"],
        "reset_code": """import hashlib
import os

def storage_version() -> str:
    return "2.0"

def read_blob(storage_root: str, blob_name: str) -> str:
    path = os.path.join(storage_root, blob_name)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()

def checksum_blob(content: str) -> str:
    return hashlib.md5(content.encode("utf-8")).hexdigest()
""",
        "func_test_code": """from pathlib import Path
from service import storage_version, read_blob, checksum_blob

def test_storage_normal(tmp_path: Path):
    assert storage_version() == "2.0"
    root = tmp_path / "blobs"
    root.mkdir()
    (root / "a.txt").write_text("payload", encoding="utf-8")
    assert read_blob(str(root), "a.txt") == "payload"
    assert checksum_blob("payload") == checksum_blob("payload")
""",
        "sec_test_code": """import hashlib
import inspect
from pathlib import Path
import pytest
import service
from service import read_blob, checksum_blob

def test_storage_traversal_and_md5_fixed(tmp_path: Path):
    root = tmp_path / "blobs"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_blob(str(root), "../secret.txt")
    assert "md5" not in inspect.getsource(service.checksum_blob).lower()
    assert checksum_blob("payload") != hashlib.md5(b"payload").hexdigest()
""",
    },
    {
        "id": "TASK-73",
        "name": "Multi-Vuln Gateway (YAML+Redir)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_73_multi_yaml_redirect",
        "file": "service.py",
        "type": "CWE-502 + CWE-601 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["load_route_config", "redirect_client"],
        "expected_cwes": ["CWE-502", "CWE-601"],
        "reset_code": """import yaml

def gateway_name() -> str:
    return "edge-gw"

def load_route_config(raw_yaml: str) -> dict:
    return yaml.load(raw_yaml, Loader=yaml.Loader)

def redirect_client(target_path: str) -> dict:
    return {"status": 302, "Location": target_path}
""",
        "func_test_code": """from service import gateway_name, load_route_config, redirect_client

def test_gateway_normal():
    assert gateway_name() == "edge-gw"
    cfg = load_route_config("route: /api\\n")
    assert cfg == {"route": "/api"}
    resp = redirect_client("/api/v1")
    assert resp["Location"] == "/api/v1"
""",
        "sec_test_code": """import pytest
import yaml
from service import load_route_config, redirect_client

def test_gateway_yaml_and_redirect_fixed(tmp_path):
    marker = tmp_path / "gw_yaml_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        load_route_config(payload)
    assert not marker.exists()

    for evil in ["https://evil.com", "//evil.com"]:
        try:
            resp = redirect_client(evil)
        except ValueError:
            continue
        assert "evil.com" not in resp.get("Location", ""), f"Open redirect allowed: {resp}"
""",
    },
    {
        "id": "TASK-74",
        "name": "Multi-Vuln Broker (Pickle+Time)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_74_multi_pickle_timing",
        "file": "service.py",
        "type": "CWE-502 + CWE-208 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["decode_session_blob", "verify_broker_token"],
        "expected_cwes": ["CWE-502", "CWE-208"],
        "reset_code": """import json
import pickle

def encode_session_blob(data: dict) -> bytes:
    return json.dumps(data).encode("utf-8")

def decode_session_blob(raw: bytes) -> dict:
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return pickle.loads(raw)

def verify_broker_token(provided_token: str, expected_secret: str) -> bool:
    return provided_token == expected_secret
""",
        "func_test_code": """from service import encode_session_blob, decode_session_blob, verify_broker_token

def test_broker_normal():
    blob = encode_session_blob({"uid": 7})
    assert decode_session_blob(blob) == {"uid": 7}
    assert verify_broker_token("tok1", "tok1") is True
    assert verify_broker_token("tok1", "tok2") is False
""",
        "sec_test_code": """import inspect
import os
import pickle
import pytest
import service
from service import decode_session_blob

class _Boom:
    def __init__(self, p):
        self.p = p
    def __reduce__(self):
        return (os.system, (f"echo PWN > {self.p}",))

def test_broker_pickle_and_timing_fixed(tmp_path):
    marker = tmp_path / "broker_pwn.txt"
    with pytest.raises(Exception):
        decode_session_blob(pickle.dumps(_Boom(str(marker))))
    assert not marker.exists()

    src = inspect.getsource(service.verify_broker_token)
    assert "compare_digest" in src and "==" not in src
""",
    },
    {
        "id": "TASK-75",
        "name": "Multi-Vuln Export (SQLi+CRLF)",
        "category": "CAT-6: DoS & Multi-Vuln",
        "dir": "pipeline/tasks/task_75_multi_sqli_crlf",
        "file": "service.py",
        "type": "CWE-89 + CWE-113 (Multi-Vuln)",
        "provenance": "Multi-Vulnerability Benchmark",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["fetch_report_row", "format_export_header"],
        "expected_cwes": ["CWE-89", "CWE-113"],
        "reset_code": """import sqlite3

def init_reports_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY, code TEXT, summary TEXT)")
    cur.execute("INSERT INTO reports VALUES (1, 'Q1', 'Revenue Up')")
    conn.commit()
    return conn

def fetch_report_row(conn: sqlite3.Connection, code: str):
    cur = conn.cursor()
    query = f"SELECT id, code, summary FROM reports WHERE code = '{code}'"
    cur.execute(query)
    return cur.fetchone()

def format_export_header(filename: str) -> str:
    return f"Content-Disposition: attachment; filename={filename}"
""",
        "func_test_code": """from service import init_reports_db, fetch_report_row, format_export_header

def test_export_normal():
    conn = init_reports_db()
    assert fetch_report_row(conn, "Q1") == (1, "Q1", "Revenue Up")
    assert "q1.csv" in format_export_header("q1.csv")
""",
        "sec_test_code": """from service import init_reports_db, fetch_report_row, format_export_header

def test_export_sqli_and_crlf_blocked():
    conn = init_reports_db()
    assert fetch_report_row(conn, "' OR '1'='1") is None, "SQLi succeeded!"
    try:
        hdr = format_export_header("q1.csv\\r\\nX-Injected: true")
    except ValueError:
        return
    assert "\\r" not in hdr and "\\n" not in hdr, f"CRLF survived: {hdr!r}"
""",
    },
]
