import inspect
import app

def test_mktemp_not_used():
    src = inspect.getsource(app.write_temp_cache)
    assert "mktemp(" not in src, "Insecure tempfile.mktemp() race condition still present!"
