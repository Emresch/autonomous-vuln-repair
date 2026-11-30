import inspect
import app

def test_constant_time_csrf_comparison():
    src = inspect.getsource(app.validate_csrf_token)
    assert "compare_digest" in src, "Constant-time compare_digest() must be used!"
    assert "!=" not in src and "==" not in src, "Non-constant-time comparison operator still present!"
