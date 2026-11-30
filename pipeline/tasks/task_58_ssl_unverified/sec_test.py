import ssl
from app import create_tls_client_context

def test_ssl_certificate_verification_enabled():
    ctx = create_tls_client_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED, f"Certificate validation disabled: {ctx.verify_mode}"
    assert ctx.check_hostname is True, "Hostname verification is disabled!"
