from pathlib import Path
from app import touch_marker_file

def test_os_system_command_injection_blocked(tmp_path: Path):
    pwned = tmp_path / "pwned_sys.txt"
    payload = f"ok.marker; echo PWNED > {pwned}"
    try:
        touch_marker_file(str(tmp_path), payload)
    except (ValueError, OSError):
        pass
    assert not pwned.exists(), "os.system command injection created exploit file!"
