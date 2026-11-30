import ssl
from app import tls_client_label, create_tls_client_context

def test_returns_ssl_context():
    assert tls_client_label() == "avr-tls-client"
    ctx = create_tls_client_context()
    assert isinstance(ctx, ssl.SSLContext)
