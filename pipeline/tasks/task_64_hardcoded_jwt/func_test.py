from app import jwt_issuer, load_jwt_secret

def test_reads_jwt_secret_from_env(monkeypatch):
    assert jwt_issuer() == "avr-auth-service"
    monkeypatch.setenv("JWT_SECRET_KEY", "prod_secret_from_vault")
    assert load_jwt_secret() == "prod_secret_from_vault"
