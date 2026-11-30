import subprocess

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
