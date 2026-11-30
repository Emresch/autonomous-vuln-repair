from pathlib import Path
from app import count_file_lines

def test_os_popen_injection_blocked(tmp_path: Path):
    sample = tmp_path / "data.txt"
    sample.write_text("hello\n", encoding="utf-8")
    pwned = tmp_path / "pwned_popen.txt"
    payload = f"{sample}; echo HACKED > {pwned}"
    try:
        count_file_lines(payload)
    except (ValueError, OSError, FileNotFoundError):
        pass
    assert not pwned.exists(), "os.popen command injection executed shell payload!"
