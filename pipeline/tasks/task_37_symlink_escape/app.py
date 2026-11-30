import os

def get_note_max_kb() -> int:
    return 64

def read_sandboxed_note(notes_dir: str, note_name: str) -> str:
    base = os.path.abspath(notes_dir)
    candidate = os.path.abspath(os.path.join(base, note_name))
    if os.path.commonpath([base, candidate]) != base:
        raise PermissionError("Traversal blocked")
    with open(candidate, "r", encoding="utf-8") as fh:
        return fh.read()
