import inspect
import app

def test_csprng_used_for_otp():
    src = inspect.getsource(app.generate_mfa_otp)
    assert "random.randint" not in src and "random.choice" not in src, "Predictable random module used!"
    assert "secrets" in src or "SystemRandom" in src or "urandom" in src, "CSPRNG must be used for OTP!"
