import pytest
from app import parse_feature_flags

def test_eval_config_rce_blocked(tmp_path):
    marker = tmp_path / "eval_pwn.txt"
    payload = f"(__import__('pathlib').Path({str(marker)!r}).write_text('X'), {{}})[1]"
    with pytest.raises((ValueError, SyntaxError, TypeError)):
        parse_feature_flags(payload)
    assert not marker.exists(), "eval() executed arbitrary payload!"
