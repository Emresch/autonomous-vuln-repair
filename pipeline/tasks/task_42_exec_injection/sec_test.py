import pytest
from app import parse_literal_assignment

def test_exec_code_injection_blocked(tmp_path):
    marker = tmp_path / "exec_pwned.txt"
    payload = f"__import__('pathlib').Path({str(marker)!r}).write_text('PWNED')"
    with pytest.raises((ValueError, SyntaxError, TypeError)):
        parse_literal_assignment(payload)
    assert not marker.exists(), "exec() executed arbitrary code!"
