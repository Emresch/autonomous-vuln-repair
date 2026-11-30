from pathlib import Path
from app import inspect_file_bytes

def test_popen_shell_injection_blocked(tmp_path: Path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"abcd")
    pwned = tmp_path / "pwned_popen2.txt"
    payload = f"{f}; echo PWN > {pwned}"
    try:
        inspect_file_bytes(payload)
    except Exception:
        pass
    assert not pwned.exists(), "subprocess.Popen(shell=True) allowed command injection!"
