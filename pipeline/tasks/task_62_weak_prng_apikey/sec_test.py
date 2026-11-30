import inspect
import app

def test_csprng_used_for_api_key():
    src = inspect.getsource(app.mint_api_key)
    assert "random.choices" not in src and "random.choice" not in src, "Non-crypto random used!"
    assert "secrets" in src or "SystemRandom" in src or "urandom" in src, "CSPRNG required for API key!"
