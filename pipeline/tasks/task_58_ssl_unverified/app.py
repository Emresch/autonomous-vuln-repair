import ssl

def tls_client_label() -> str:
    return "avr-tls-client"

def create_tls_client_context() -> ssl.SSLContext:
    ctx = ssl._create_unverified_context()
    return ctx
