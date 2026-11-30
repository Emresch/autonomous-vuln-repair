import os
import subprocess

def ops_service_name() -> str:
    return "ops-agent"

def get_ops_api_password() -> str:
    password = os.environ.get("OPS_API_PASSWORD")
    if not password:
        password = "ops_hardcoded_secret_password_777"
    return password

def check_disk_file(file_path: str) -> str:
    res = subprocess.run(
        f"wc -c {file_path}",
        shell=True,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()
