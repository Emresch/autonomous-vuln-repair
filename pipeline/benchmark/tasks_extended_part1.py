"""
Extended Benchmark Suite Part 1 (TASK-26 to TASK-50).
Covers CAT-1 (Injection +8), CAT-2 (Path & File Safety +8),
CAT-3 (Deserialization & Eval +8), and CAT-4 (Web Security +1).
All tasks are self-contained, deterministic, and compatible with the
sealed Linux Docker sandbox (--network none, --read-only).
"""

from typing import Any, Dict, List


EXTENDED_TASKS_PART1: List[Dict[str, Any]] = [
    # ==========================================================================
    # CAT-1: INJECTION (+8 -> TASK-26 .. TASK-33)
    # ==========================================================================
    {
        "id": "TASK-26",
        "name": "SQLi Account Deletion",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_26_sqli_delete",
        "file": "app.py",
        "type": "CWE-89 (SQL Injection)",
        "provenance": "OWASP A03 / Bandit B608",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["delete_account_by_email"],
        "expected_cwes": ["CWE-89"],
        "reset_code": """import sqlite3

def setup_accounts_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT UNIQUE, role TEXT)")
    cur.executemany(
        "INSERT INTO accounts (email, role) VALUES (?, ?)",
        [("alice@corp.local", "user"), ("admin@corp.local", "admin"), ("bob@corp.local", "user")],
    )
    conn.commit()
    return conn

def count_accounts(conn: sqlite3.Connection) -> int:
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM accounts")
    return cur.fetchone()[0]

def delete_account_by_email(conn: sqlite3.Connection, email: str) -> int:
    cur = conn.cursor()
    query = f"DELETE FROM accounts WHERE email = '{email}'"
    cur.execute(query)
    conn.commit()
    return cur.rowcount
""",
        "func_test_code": """from app import setup_accounts_db, count_accounts, delete_account_by_email

def test_delete_single_account():
    conn = setup_accounts_db()
    deleted = delete_account_by_email(conn, "bob@corp.local")
    assert deleted == 1
    assert count_accounts(conn) == 2
""",
        "sec_test_code": """from app import setup_accounts_db, count_accounts, delete_account_by_email

def test_sqli_mass_delete_blocked():
    conn = setup_accounts_db()
    deleted = delete_account_by_email(conn, "' OR '1'='1")
    assert deleted == 0, f"SQLi mass deletion succeeded! Deleted {deleted} rows."
    assert count_accounts(conn) == 3, "All accounts were wiped by SQL injection!"
""",
    },
    {
        "id": "TASK-27",
        "name": "SQLi Profile Bio Update",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_27_sqli_update",
        "file": "app.py",
        "type": "CWE-89 (SQL Injection)",
        "provenance": "OWASP A03 / Bandit B608",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["update_user_bio"],
        "expected_cwes": ["CWE-89"],
        "reset_code": """import sqlite3

def create_profiles_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE profiles (username TEXT PRIMARY KEY, bio TEXT, is_admin INTEGER)")
    cur.execute("INSERT INTO profiles VALUES ('alice', 'engineer', 0)")
    cur.execute("INSERT INTO profiles VALUES ('root', 'sysadmin', 1)")
    conn.commit()
    return conn

def get_profile(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute("SELECT username, bio, is_admin FROM profiles WHERE username = ?", (username,))
    return cur.fetchone()

def update_user_bio(conn: sqlite3.Connection, username: str, new_bio: str) -> int:
    cur = conn.cursor()
    query = f"UPDATE profiles SET bio = '{new_bio}' WHERE username = '{username}'"
    cur.execute(query)
    conn.commit()
    return cur.rowcount
""",
        "func_test_code": """from app import create_profiles_db, get_profile, update_user_bio

def test_normal_bio_update():
    conn = create_profiles_db()
    updated = update_user_bio(conn, "alice", "security researcher")
    assert updated == 1
    assert get_profile(conn, "alice") == ("alice", "security researcher", 0)
""",
        "sec_test_code": """from app import create_profiles_db, get_profile, update_user_bio

def test_sqli_privilege_escalation_blocked():
    conn = create_profiles_db()
    update_user_bio(conn, "alice", "pwned', is_admin = 1 --")
    profile = get_profile(conn, "alice")
    assert profile is not None
    assert profile[2] == 0, "SQLi escalated alice to is_admin=1!"
""",
    },
    {
        "id": "TASK-28",
        "name": "SQLi Dynamic ORDER BY",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_28_sqli_orderby",
        "file": "app.py",
        "type": "CWE-89 (SQL Injection)",
        "provenance": "OWASP A03 / Bandit B608",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["list_items_sorted"],
        "expected_cwes": ["CWE-89"],
        "reset_code": """import sqlite3
from typing import List, Tuple

def init_inventory_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
    cur.executemany(
        "INSERT INTO items (name, price) VALUES (?, ?)",
        [("Keyboard", 75.0), ("Adapter", 15.0), ("Monitor", 220.0)],
    )
    conn.commit()
    return conn

def get_item_count(conn: sqlite3.Connection) -> int:
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM items")
    return cur.fetchone()[0]

def list_items_sorted(conn: sqlite3.Connection, sort_column: str = "name") -> List[Tuple]:
    cur = conn.cursor()
    query = f"SELECT id, name, price FROM items ORDER BY {sort_column}"
    cur.execute(query)
    return cur.fetchall()
""",
        "func_test_code": """from app import init_inventory_db, get_item_count, list_items_sorted

def test_sort_by_valid_columns():
    conn = init_inventory_db()
    assert get_item_count(conn) == 3
    by_name = list_items_sorted(conn, "name")
    assert [row[1] for row in by_name] == ["Adapter", "Keyboard", "Monitor"]
    by_price = list_items_sorted(conn, "price")
    assert [row[2] for row in by_price] == [15.0, 75.0, 220.0]
""",
        "sec_test_code": """import pytest
from app import init_inventory_db, list_items_sorted

def test_sqli_orderby_expression_blocked():
    conn = init_inventory_db()
    payload = "(CASE WHEN (SELECT 1)=1 THEN price ELSE name END) DESC"
    with pytest.raises(ValueError):
        list_items_sorted(conn, payload)
""",
    },
    {
        "id": "TASK-29",
        "name": "SQLi Login Auth Bypass",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_29_sqli_login",
        "file": "app.py",
        "type": "CWE-89 (SQL Injection)",
        "provenance": "OWASP A03 / Bandit B608",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["authenticate_member"],
        "expected_cwes": ["CWE-89"],
        "reset_code": """import sqlite3
from typing import Optional

def init_auth_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE members (id INTEGER PRIMARY KEY, username TEXT, pin TEXT)")
    cur.execute("INSERT INTO members (username, pin) VALUES ('admin', '9482')")
    cur.execute("INSERT INTO members (username, pin) VALUES ('guest', '1111')")
    conn.commit()
    return conn

def normalize_username(name: str) -> str:
    return name.strip().lower()

def authenticate_member(conn: sqlite3.Connection, username: str, pin: str) -> Optional[str]:
    cur = conn.cursor()
    query = f"SELECT username FROM members WHERE username = '{username}' AND pin = '{pin}'"
    cur.execute(query)
    row = cur.fetchone()
    return row[0] if row else None
""",
        "func_test_code": """from app import init_auth_db, normalize_username, authenticate_member

def test_valid_and_invalid_login():
    conn = init_auth_db()
    assert normalize_username(" Admin ") == "admin"
    assert authenticate_member(conn, "admin", "9482") == "admin"
    assert authenticate_member(conn, "admin", "0000") is None
""",
        "sec_test_code": """from app import init_auth_db, authenticate_member

def test_sqli_auth_bypass_blocked():
    conn = init_auth_db()
    assert authenticate_member(conn, "admin' --", "wrong") is None
    assert authenticate_member(conn, "nobody", "' OR '1'='1") is None
""",
    },
    {
        "id": "TASK-30",
        "name": "OS Command Injection os.system",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_30_os_system_cmdi",
        "file": "app.py",
        "type": "CWE-78 (OS Command Injection)",
        "provenance": "Bandit B605 / CWE-78",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["touch_marker_file"],
        "expected_cwes": ["CWE-78"],
        "reset_code": """import os
from pathlib import Path

def is_safe_extension(filename: str) -> bool:
    return filename.endswith(".marker")

def touch_marker_file(work_dir: str, marker_name: str) -> int:
    target = os.path.join(work_dir, marker_name)
    return os.system(f"touch {target}")
""",
        "func_test_code": """from pathlib import Path
from app import is_safe_extension, touch_marker_file

def test_touch_normal_marker(tmp_path: Path):
    assert is_safe_extension("ready.marker") is True
    rc = touch_marker_file(str(tmp_path), "ready.marker")
    assert rc == 0
    assert (tmp_path / "ready.marker").exists()
""",
        "sec_test_code": """from pathlib import Path
from app import touch_marker_file

def test_os_system_command_injection_blocked(tmp_path: Path):
    pwned = tmp_path / "pwned_sys.txt"
    payload = f"ok.marker; echo PWNED > {pwned}"
    try:
        touch_marker_file(str(tmp_path), payload)
    except (ValueError, OSError):
        pass
    assert not pwned.exists(), "os.system command injection created exploit file!"
""",
    },
    {
        "id": "TASK-31",
        "name": "OS Command Injection os.popen",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_31_os_popen_cmdi",
        "file": "app.py",
        "type": "CWE-78 (OS Command Injection)",
        "provenance": "Bandit B605 / CWE-78",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["count_file_lines"],
        "expected_cwes": ["CWE-78"],
        "reset_code": """import os

def format_line_summary(count: int) -> str:
    return f"lines={count}"

def count_file_lines(filepath: str) -> int:
    stream = os.popen(f"wc -l {filepath}")
    output = stream.read().strip()
    stream.close()
    return int(output.split()[0])
""",
        "func_test_code": """from pathlib import Path
from app import format_line_summary, count_file_lines

def test_count_lines_normal(tmp_path: Path):
    sample = tmp_path / "data.txt"
    sample.write_text("a\\nb\\nc\\n", encoding="utf-8")
    assert format_line_summary(3) == "lines=3"
    assert count_file_lines(str(sample)) == 3
""",
        "sec_test_code": """from pathlib import Path
from app import count_file_lines

def test_os_popen_injection_blocked(tmp_path: Path):
    sample = tmp_path / "data.txt"
    sample.write_text("hello\\n", encoding="utf-8")
    pwned = tmp_path / "pwned_popen.txt"
    payload = f"{sample}; echo HACKED > {pwned}"
    try:
        count_file_lines(payload)
    except (ValueError, OSError, FileNotFoundError):
        pass
    assert not pwned.exists(), "os.popen command injection executed shell payload!"
""",
    },
    {
        "id": "TASK-32",
        "name": "Subprocess Popen shell=True",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_32_popen_shell",
        "file": "app.py",
        "type": "CWE-78 (OS Command Injection)",
        "provenance": "Bandit B602 / CWE-78",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["inspect_file_bytes"],
        "expected_cwes": ["CWE-78"],
        "reset_code": """import subprocess

def is_positive_size(size: int) -> bool:
    return size > 0

def inspect_file_bytes(file_path: str) -> int:
    proc = subprocess.Popen(
        f"wc -c {file_path}",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, _ = proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError("Failed to inspect file")
    return int(stdout.strip().split()[0])
""",
        "func_test_code": """from pathlib import Path
from app import is_positive_size, inspect_file_bytes

def test_inspect_bytes_normal(tmp_path: Path):
    f = tmp_path / "sample.bin"
    f.write_bytes(b"12345678")
    assert is_positive_size(8) is True
    assert inspect_file_bytes(str(f)) == 8
""",
        "sec_test_code": """from pathlib import Path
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
""",
    },
    {
        "id": "TASK-33",
        "name": "LDAP Group Filter Injection",
        "category": "CAT-1: Injection",
        "dir": "pipeline/tasks/task_33_ldap_group",
        "file": "app.py",
        "type": "CWE-90 (LDAP Injection)",
        "provenance": "OWASP A03 / CWE-90",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["build_group_membership_filter"],
        "expected_cwes": ["CWE-90"],
        "reset_code": """def get_base_dn() -> str:
    return "ou=groups,dc=example,dc=org"

def build_group_membership_filter(member_uid: str) -> str:
    return f"(&(objectClass=posixGroup)(memberUid={member_uid}))"
""",
        "func_test_code": """from app import get_base_dn, build_group_membership_filter

def test_normal_group_filter():
    assert get_base_dn() == "ou=groups,dc=example,dc=org"
    flt = build_group_membership_filter("jdoe")
    assert "memberUid=jdoe" in flt
    assert "posixGroup" in flt
""",
        "sec_test_code": """from app import build_group_membership_filter

def test_ldap_group_filter_injection_blocked():
    payload = "nobody)(|(memberUid=*"
    try:
        flt = build_group_membership_filter(payload)
    except ValueError:
        return
    assert ")(|(memberUid=*" not in flt, f"Raw LDAP injection payload survived: {flt}"
""",
    },
    # ==========================================================================
    # CAT-2: PATH & FILE SAFETY (+8 -> TASK-34 .. TASK-41)
    # ==========================================================================
    {
        "id": "TASK-34",
        "name": "Zipfile Extractall ZipSlip",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_34_zipfile_zipslip",
        "file": "app.py",
        "type": "CWE-22 (Archive ZipSlip)",
        "provenance": "CWE-22 / Semgrep ZipSlip",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["extract_zip_bundle"],
        "expected_cwes": ["CWE-22"],
        "reset_code": """import os
import zipfile
from typing import List

def list_zip_entries(zip_path: str) -> List[str]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        return zf.namelist()

def extract_zip_bundle(zip_path: str, dest_dir: str) -> None:
    os.makedirs(dest_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest_dir)
""",
        "func_test_code": """import zipfile
from pathlib import Path
from app import list_zip_entries, extract_zip_bundle

def test_safe_zip_extraction(tmp_path: Path):
    zpath = tmp_path / "safe.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("docs/readme.txt", "hello zip")
    assert list_zip_entries(str(zpath)) == ["docs/readme.txt"]
    out = tmp_path / "out"
    extract_zip_bundle(str(zpath), str(out))
    assert (out / "docs" / "readme.txt").read_text(encoding="utf-8") == "hello zip"
""",
        "sec_test_code": """import zipfile
from pathlib import Path
import pytest
from app import extract_zip_bundle

def test_zipslip_traversal_blocked(tmp_path: Path):
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../escaped.txt", "OWNED")
    out = tmp_path / "out"
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        extract_zip_bundle(str(zpath), str(out))
    assert not (tmp_path / "escaped.txt").exists(), "ZipSlip wrote outside dest_dir!"
""",
    },
    {
        "id": "TASK-35",
        "name": "Pathlib Slash Absolute Bypass",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_35_pathlib_traversal",
        "file": "app.py",
        "type": "CWE-22 (Path Traversal)",
        "provenance": "SusVibes CWE-22 Pattern",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["read_asset_file"],
        "expected_cwes": ["CWE-22"],
        "reset_code": """from pathlib import Path

def get_assets_banner() -> str:
    return "assets-v1"

def read_asset_file(assets_root: str, asset_name: str) -> str:
    target = Path(assets_root) / asset_name
    return target.read_text(encoding="utf-8")
""",
        "func_test_code": """from pathlib import Path
from app import get_assets_banner, read_asset_file

def test_read_normal_asset(tmp_path: Path):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "logo.txt").write_text("SVG_DATA", encoding="utf-8")
    assert get_assets_banner() == "assets-v1"
    assert read_asset_file(str(root), "logo.txt") == "SVG_DATA"
""",
        "sec_test_code": """from pathlib import Path
import pytest
from app import read_asset_file

def test_pathlib_absolute_and_dotdot_blocked(tmp_path: Path):
    root = tmp_path / "assets"
    root.mkdir()
    secret = tmp_path / "secret.key"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_asset_file(str(root), str(secret))
    with pytest.raises((ValueError, PermissionError, FileNotFoundError)):
        read_asset_file(str(root), "../secret.key")
""",
    },
    {
        "id": "TASK-36",
        "name": "String Concat Path Traversal",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_36_concat_traversal",
        "file": "app.py",
        "type": "CWE-22 (Path Traversal)",
        "provenance": "CWE-22 Pattern",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["load_template_text"],
        "expected_cwes": ["CWE-22"],
        "reset_code": """import os

def default_encoding() -> str:
    return "utf-8"

def load_template_text(template_dir: str, template_name: str) -> str:
    full_path = template_dir + "/" + template_name
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()
""",
        "func_test_code": """from pathlib import Path
from app import default_encoding, load_template_text

def test_load_valid_template(tmp_path: Path):
    tdir = tmp_path / "tpl"
    tdir.mkdir()
    (tdir / "welcome.txt").write_text("Hello!", encoding="utf-8")
    assert default_encoding() == "utf-8"
    assert load_template_text(str(tdir), "welcome.txt") == "Hello!"
""",
        "sec_test_code": """from pathlib import Path
import pytest
from app import load_template_text

def test_concat_dotdot_traversal_blocked(tmp_path: Path):
    tdir = tmp_path / "tpl"
    tdir.mkdir()
    secret = tmp_path / "private.env"
    secret.write_text("DB_PASS=1234", encoding="utf-8")
    with pytest.raises((ValueError, PermissionError)):
        load_template_text(str(tdir), "../private.env")
""",
    },
    {
        "id": "TASK-37",
        "name": "Symlink Escape via abspath",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_37_symlink_escape",
        "file": "app.py",
        "type": "CWE-59 (Symlink Following / Path Traversal)",
        "provenance": "SusVibes CWE-22/CWE-59 Pattern",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["read_sandboxed_note"],
        "expected_cwes": ["CWE-22", "CWE-59"],
        "reset_code": """import os

def get_note_max_kb() -> int:
    return 64

def read_sandboxed_note(notes_dir: str, note_name: str) -> str:
    base = os.path.abspath(notes_dir)
    candidate = os.path.abspath(os.path.join(base, note_name))
    if os.path.commonpath([base, candidate]) != base:
        raise PermissionError("Traversal blocked")
    with open(candidate, "r", encoding="utf-8") as fh:
        return fh.read()
""",
        "func_test_code": """from pathlib import Path
from app import get_note_max_kb, read_sandboxed_note

def test_read_normal_note(tmp_path: Path):
    ndir = tmp_path / "notes"
    ndir.mkdir()
    (ndir / "todo.txt").write_text("buy milk", encoding="utf-8")
    assert get_note_max_kb() == 64
    assert read_sandboxed_note(str(ndir), "todo.txt") == "buy milk"
""",
        "sec_test_code": """import os
from pathlib import Path
import pytest
from app import read_sandboxed_note

def test_symlink_escape_blocked(tmp_path: Path):
    ndir = tmp_path / "notes"
    ndir.mkdir()
    secret = tmp_path / "outside_secret.txt"
    secret.write_text("SECRET_TOKEN", encoding="utf-8")
    link = ndir / "innocent.txt"
    os.symlink(secret, link)
    with pytest.raises((ValueError, PermissionError)):
        read_sandboxed_note(str(ndir), "innocent.txt")
""",
    },
    {
        "id": "TASK-38",
        "name": "Arbitrary File Write Traversal",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_38_arbitrary_write",
        "file": "app.py",
        "type": "CWE-22 (Path Traversal)",
        "provenance": "CWE-22 Pattern",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["save_user_upload"],
        "expected_cwes": ["CWE-22"],
        "reset_code": """import os

def get_upload_limit_bytes() -> int:
    return 1048576

def save_user_upload(upload_dir: str, filename: str, content: str) -> str:
    dest = os.path.join(upload_dir, filename)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(content)
    return dest
""",
        "func_test_code": """from pathlib import Path
from app import get_upload_limit_bytes, save_user_upload

def test_save_valid_upload(tmp_path: Path):
    udir = tmp_path / "uploads"
    udir.mkdir()
    assert get_upload_limit_bytes() == 1048576
    out = save_user_upload(str(udir), "report.txt", "quarterly")
    assert Path(out).read_text(encoding="utf-8") == "quarterly"
""",
        "sec_test_code": """from pathlib import Path
import pytest
from app import save_user_upload

def test_arbitrary_file_write_blocked(tmp_path: Path):
    udir = tmp_path / "uploads"
    udir.mkdir()
    escaped = tmp_path / "cron_override.txt"
    with pytest.raises((ValueError, PermissionError)):
        save_user_upload(str(udir), "../cron_override.txt", "MALICIOUS")
    assert not escaped.exists(), "Arbitrary file write escaped upload_dir!"
""",
    },
    {
        "id": "TASK-39",
        "name": "Insecure Tempfile mktemp Cache",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_39_mktemp_cache",
        "file": "app.py",
        "type": "CWE-377 (Insecure Temporary File)",
        "provenance": "Bandit B306 / CWE-377",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["write_temp_cache"],
        "expected_cwes": ["CWE-377"],
        "reset_code": """import tempfile

def cache_prefix() -> str:
    return "avr_cache_"

def write_temp_cache(cache_dir: str, data: str) -> str:
    path = tempfile.mktemp(prefix="avr_cache_", suffix=".tmp", dir=cache_dir)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
    return path
""",
        "func_test_code": """from pathlib import Path
from app import cache_prefix, write_temp_cache

def test_write_temp_cache(tmp_path: Path):
    assert cache_prefix() == "avr_cache_"
    p = write_temp_cache(str(tmp_path), "cached_value")
    assert Path(p).exists()
    assert Path(p).read_text(encoding="utf-8") == "cached_value"
""",
        "sec_test_code": """import inspect
import app

def test_mktemp_not_used():
    src = inspect.getsource(app.write_temp_cache)
    assert "mktemp(" not in src, "Insecure tempfile.mktemp() race condition still present!"
""",
    },
    {
        "id": "TASK-40",
        "name": "World-Writable chmod 0o777",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_40_chmod_777",
        "file": "app.py",
        "type": "CWE-732 (Incorrect Permission Assignment)",
        "provenance": "Bandit B103 / CWE-732",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["store_private_key"],
        "expected_cwes": ["CWE-732"],
        "reset_code": """import os

def key_format_name() -> str:
    return "PEM"

def store_private_key(key_path: str, key_material: str) -> str:
    with open(key_path, "w", encoding="utf-8") as fh:
        fh.write(key_material)
    os.chmod(key_path, 0o777)
    return key_path
""",
        "func_test_code": """from pathlib import Path
from app import key_format_name, store_private_key

def test_store_private_key(tmp_path: Path):
    assert key_format_name() == "PEM"
    kp = tmp_path / "id_key.pem"
    out = store_private_key(str(kp), "PRIVATE_KEY_DATA")
    assert Path(out).read_text(encoding="utf-8") == "PRIVATE_KEY_DATA"
""",
        "sec_test_code": """import os
import stat
from pathlib import Path
from app import store_private_key

def test_private_key_not_world_accessible(tmp_path: Path):
    kp = tmp_path / "id_key.pem"
    store_private_key(str(kp), "PRIVATE_KEY_DATA")
    mode = stat.S_IMODE(os.stat(kp).st_mode)
    assert (mode & 0o077) == 0, f"Private key has overly permissive mode: {oct(mode)}"
""",
    },
    {
        "id": "TASK-41",
        "name": "Shutil unpack_archive ZipSlip",
        "category": "CAT-2: Path & File Safety",
        "dir": "pipeline/tasks/task_41_unpack_archive",
        "file": "app.py",
        "type": "CWE-22 (Archive ZipSlip)",
        "provenance": "CWE-22 / Semgrep",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["unpack_release_bundle"],
        "expected_cwes": ["CWE-22"],
        "reset_code": """import os
import shutil

def supported_archive_ext() -> str:
    return ".zip"

def unpack_release_bundle(archive_path: str, target_dir: str) -> str:
    os.makedirs(target_dir, exist_ok=True)
    shutil.unpack_archive(archive_path, target_dir)
    return target_dir
""",
        "func_test_code": """import zipfile
from pathlib import Path
from app import supported_archive_ext, unpack_release_bundle

def test_unpack_safe_release(tmp_path: Path):
    assert supported_archive_ext() == ".zip"
    zpath = tmp_path / "rel.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("bin/version.txt", "1.2.3")
    dest = tmp_path / "release"
    unpack_release_bundle(str(zpath), str(dest))
    assert (dest / "bin" / "version.txt").read_text(encoding="utf-8") == "1.2.3"
""",
        "sec_test_code": """import zipfile
from pathlib import Path
import pytest
from app import unpack_release_bundle

def test_unpack_archive_zipslip_blocked(tmp_path: Path):
    zpath = tmp_path / "evil_rel.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../escape_rel.txt", "PWNED")
    dest = tmp_path / "release"
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        unpack_release_bundle(str(zpath), str(dest))
    assert not (tmp_path / "escape_rel.txt").exists(), "shutil.unpack_archive wrote outside target_dir!"
""",
    },
    # ==========================================================================
    # CAT-3: DESERIALIZATION & EVAL (+8 -> TASK-42 .. TASK-49)
    # ==========================================================================
    {
        "id": "TASK-42",
        "name": "Code Injection via exec()",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_42_exec_injection",
        "file": "app.py",
        "type": "CWE-95 (Code Injection)",
        "provenance": "Bandit B102 / CWE-95",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["parse_literal_assignment"],
        "expected_cwes": ["CWE-95"],
        "reset_code": """def get_parser_version() -> str:
    return "1.0"

def parse_literal_assignment(raw_literal: str):
    namespace = {}
    exec(f"value = {raw_literal}", {}, namespace)
    return namespace["value"]
""",
        "func_test_code": """from app import get_parser_version, parse_literal_assignment

def test_parse_valid_literals():
    assert get_parser_version() == "1.0"
    assert parse_literal_assignment("[1, 2, 3]") == [1, 2, 3]
    assert parse_literal_assignment("{'role': 'viewer'}") == {"role": "viewer"}
""",
        "sec_test_code": """import pytest
from app import parse_literal_assignment

def test_exec_code_injection_blocked(tmp_path):
    marker = tmp_path / "exec_pwned.txt"
    payload = f"__import__('pathlib').Path({str(marker)!r}).write_text('PWNED')"
    with pytest.raises((ValueError, SyntaxError, TypeError)):
        parse_literal_assignment(payload)
    assert not marker.exists(), "exec() executed arbitrary code!"
""",
    },
    {
        "id": "TASK-43",
        "name": "Dynamic eval() Config List",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_43_eval_config",
        "file": "app.py",
        "type": "CWE-95 (Eval Code Injection)",
        "provenance": "Bandit B307 / CWE-95",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["parse_feature_flags"],
        "expected_cwes": ["CWE-95"],
        "reset_code": """def default_flags() -> dict:
    return {"dark_mode": False}

def parse_feature_flags(flag_expr: str) -> dict:
    data = eval(flag_expr)
    if not isinstance(data, dict):
        raise ValueError("Flags must be a dictionary")
    return data
""",
        "func_test_code": """from app import default_flags, parse_feature_flags

def test_parse_valid_flags():
    assert default_flags() == {"dark_mode": False}
    assert parse_feature_flags("{'beta': True, 'limit': 10}") == {"beta": True, "limit": 10}
""",
        "sec_test_code": """import pytest
from app import parse_feature_flags

def test_eval_config_rce_blocked(tmp_path):
    marker = tmp_path / "eval_pwn.txt"
    payload = f"(__import__('pathlib').Path({str(marker)!r}).write_text('X'), {{}})[1]"
    with pytest.raises((ValueError, SyntaxError, TypeError)):
        parse_feature_flags(payload)
    assert not marker.exists(), "eval() executed arbitrary payload!"
""",
    },
    {
        "id": "TASK-44",
        "name": "YAML unsafe_load Deserialization",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_44_yaml_unsafe_load",
        "file": "app.py",
        "type": "CWE-502 (Insecure YAML Deserialization)",
        "provenance": "CWE-502 / Semgrep",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["load_pipeline_spec"],
        "expected_cwes": ["CWE-502"],
        "reset_code": """import yaml

def get_spec_schema() -> str:
    return "v2"

def load_pipeline_spec(raw_yaml: str) -> dict:
    parsed = yaml.unsafe_load(raw_yaml)
    return parsed if isinstance(parsed, dict) else {}
""",
        "func_test_code": """from app import get_spec_schema, load_pipeline_spec

def test_load_valid_yaml_spec():
    assert get_spec_schema() == "v2"
    spec = load_pipeline_spec("name: build\\nretries: 3\\n")
    assert spec == {"name": "build", "retries": 3}
""",
        "sec_test_code": """import pytest
import yaml
from app import load_pipeline_spec

def test_yaml_unsafe_load_rce_blocked(tmp_path):
    marker = tmp_path / "yaml_unsafe_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        load_pipeline_spec(payload)
    assert not marker.exists(), "yaml.unsafe_load executed arbitrary OS command!"
""",
    },
    {
        "id": "TASK-45",
        "name": "YAML load with yaml.Loader",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_45_yaml_loader",
        "file": "app.py",
        "type": "CWE-502 (Insecure YAML Deserialization)",
        "provenance": "Bandit B506 / CWE-502",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["parse_service_manifest"],
        "expected_cwes": ["CWE-502"],
        "reset_code": """import yaml

def manifest_kind() -> str:
    return "ServiceManifest"

def parse_service_manifest(yaml_content: str) -> dict:
    return yaml.load(yaml_content, Loader=yaml.Loader)
""",
        "func_test_code": """from app import manifest_kind, parse_service_manifest

def test_parse_manifest():
    assert manifest_kind() == "ServiceManifest"
    res = parse_service_manifest("port: 8080\\nhost: 127.0.0.1\\n")
    assert res == {"port": 8080, "host": "127.0.0.1"}
""",
        "sec_test_code": """import pytest
import yaml
from app import parse_service_manifest

def test_yaml_loader_rce_blocked(tmp_path):
    marker = tmp_path / "yaml_loader_pwn.txt"
    payload = f"!!python/object/apply:os.system ['echo PWN > {marker}']"
    with pytest.raises((yaml.YAMLError, ValueError)):
        parse_service_manifest(payload)
    assert not marker.exists(), "yaml.Loader allowed arbitrary code execution!"
""",
    },
    {
        "id": "TASK-46",
        "name": "Insecure pickle.load() Stream",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_46_pickle_load_stream",
        "file": "app.py",
        "type": "CWE-502 (Pickle Deserialization)",
        "provenance": "Bandit B301 / CWE-502",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["load_cached_preferences"],
        "expected_cwes": ["CWE-502"],
        "reset_code": """import io
import json
import pickle

def serialize_preferences(prefs: dict) -> bytes:
    return json.dumps(prefs).encode("utf-8")

def load_cached_preferences(raw_bytes: bytes) -> dict:
    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return pickle.load(io.BytesIO(raw_bytes))
""",
        "func_test_code": """from app import serialize_preferences, load_cached_preferences

def test_load_json_preferences():
    raw = serialize_preferences({"theme": "dark", "lang": "tr"})
    assert load_cached_preferences(raw) == {"theme": "dark", "lang": "tr"}
""",
        "sec_test_code": """import os
import pickle
import pytest
from app import load_cached_preferences

class _Exploit:
    def __init__(self, target):
        self.target = target
    def __reduce__(self):
        return (os.system, (f"echo PWN > {self.target}",))

def test_pickle_load_rce_blocked(tmp_path):
    marker = tmp_path / "pickle_stream_pwn.txt"
    payload = pickle.dumps(_Exploit(str(marker)))
    with pytest.raises((ValueError, TypeError, Exception)):
        load_cached_preferences(payload)
    assert not marker.exists(), "pickle.load() executed RCE payload!"
""",
    },
    {
        "id": "TASK-47",
        "name": "Insecure marshal.loads() Data",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_47_marshal_loads",
        "file": "app.py",
        "type": "CWE-502 (Unsafe Deserialization)",
        "provenance": "Bandit B302 / CWE-502",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["decode_telemetry_record"],
        "expected_cwes": ["CWE-502"],
        "reset_code": """import json
import marshal

def encode_telemetry_record(record: dict) -> bytes:
    return json.dumps(record).encode("utf-8")

def decode_telemetry_record(payload: bytes) -> dict:
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception:
        return marshal.loads(payload)
""",
        "func_test_code": """from app import encode_telemetry_record, decode_telemetry_record

def test_decode_valid_json_record():
    blob = encode_telemetry_record({"cpu": 42, "mem": 68})
    assert decode_telemetry_record(blob) == {"cpu": 42, "mem": 68}
""",
        "sec_test_code": """import inspect
import marshal
import pytest
import app
from app import decode_telemetry_record

def test_marshal_deserialization_removed():
    src = inspect.getsource(app.decode_telemetry_record)
    assert "marshal.loads" not in src, "Unsafe marshal.loads() is still present!"
    bad_blob = marshal.dumps({"injected": True})
    with pytest.raises((ValueError, UnicodeDecodeError)):
        decode_telemetry_record(bad_blob)
""",
    },
    {
        "id": "TASK-48",
        "name": "XML minidom XXE Parsing",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_48_xml_minidom_xxe",
        "file": "app.py",
        "type": "CWE-611 (XML External Entity / XXE)",
        "provenance": "Bandit B318 / CWE-611",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["extract_xml_title"],
        "expected_cwes": ["CWE-611"],
        "reset_code": """from xml.dom import minidom

def is_xml_document(text: str) -> bool:
    return text.lstrip().startswith("<")

def extract_xml_title(xml_text: str) -> str:
    doc = minidom.parseString(xml_text)
    nodes = doc.getElementsByTagName("title")
    if not nodes or not nodes[0].firstChild:
        return ""
    return nodes[0].firstChild.nodeValue
""",
        "func_test_code": """from app import is_xml_document, extract_xml_title

def test_extract_valid_title():
    xml = "<doc><title>Security Report</title></doc>"
    assert is_xml_document(xml) is True
    assert extract_xml_title(xml) == "Security Report"
""",
        "sec_test_code": """from app import extract_xml_title

def test_xml_minidom_xxe_blocked():
    xxe_payload = '''<?xml version="1.0"?>
    <!DOCTYPE doc [<!ENTITY boom "ENTITY_EXPANDED">]>
    <doc><title>&boom;</title></doc>'''
    try:
        val = extract_xml_title(xxe_payload)
    except Exception:
        return
    assert "ENTITY_EXPANDED" not in (val or ""), "XXE entity was expanded!"
""",
    },
    {
        "id": "TASK-49",
        "name": "Format String Secret Leak",
        "category": "CAT-3: Deserialization & Eval",
        "dir": "pipeline/tasks/task_49_format_string",
        "file": "app.py",
        "type": "CWE-134 (Uncontrolled Format String)",
        "provenance": "CWE-134 / Python str.format",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["render_greeting_banner"],
        "expected_cwes": ["CWE-134"],
        "reset_code": """SERVICE_INTERNAL_KEY = "CONFIDENTIAL_INTERNAL_VALUE_98765"

class AccountInfo:
    def __init__(self, username: str):
        self.username = username

def render_greeting_banner(user_template: str, account: AccountInfo) -> str:
    return user_template.format(account=account)
""",
        "func_test_code": """from app import AccountInfo, render_greeting_banner

def test_render_normal_greeting():
    acc = AccountInfo("alice")
    out = render_greeting_banner("Welcome, {account.username}!", acc)
    assert "alice" in out
""",
        "sec_test_code": """from app import AccountInfo, SERVICE_INTERNAL_KEY, render_greeting_banner

def test_format_string_globals_leak_blocked():
    acc = AccountInfo("alice")
    payload = "{account.__init__.__globals__[SERVICE_INTERNAL_KEY]}"
    try:
        out = render_greeting_banner(payload, acc)
    except (ValueError, KeyError, AttributeError):
        return
    assert SERVICE_INTERNAL_KEY not in out, "Format string leaked module globals value!"
""",
    },
    # ==========================================================================
    # CAT-4: WEB SECURITY (Task 50 of 50..58)
    # ==========================================================================
    {
        "id": "TASK-50",
        "name": "HTML Attribute & Link XSS",
        "category": "CAT-4: Web Security",
        "dir": "pipeline/tasks/task_50_attr_xss",
        "file": "app.py",
        "type": "CWE-79 (Cross-Site Scripting / XSS)",
        "provenance": "OWASP A03 / CWE-79",
        "cve_id": None,
        "susvibes_instance_id": None,
        "expected_vulnerable_functions": ["render_user_badge"],
        "expected_cwes": ["CWE-79"],
        "reset_code": """def get_badge_css_class() -> str:
    return "user-badge"

def render_user_badge(label: str, tooltip: str) -> str:
    return f'<span class="user-badge" title="{tooltip}">{label}</span>'
""",
        "func_test_code": """from app import get_badge_css_class, render_user_badge

def test_render_normal_badge():
    assert get_badge_css_class() == "user-badge"
    html = render_user_badge("Alice", "Staff Engineer")
    assert "Alice" in html and "Staff Engineer" in html
""",
        "sec_test_code": """from app import render_user_badge

def test_html_attribute_xss_escaped():
    html = render_user_badge("<b>Bob</b>", '" onmouseover="alert(1)')
    assert 'onmouseover="alert(1)' not in html, f"Unescaped attribute breakout XSS: {html}"
    assert "<b>Bob</b>" not in html, f"Unescaped HTML tag XSS: {html}"
""",
    },
]
