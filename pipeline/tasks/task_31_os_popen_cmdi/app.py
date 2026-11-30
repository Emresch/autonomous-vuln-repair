import os

def format_line_summary(count: int) -> str:
    return f"lines={count}"

def count_file_lines(filepath: str) -> int:
    stream = os.popen(f"wc -l {filepath}")
    output = stream.read().strip()
    stream.close()
    return int(output.split()[0])
