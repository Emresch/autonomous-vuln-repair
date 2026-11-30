import os

def default_encoding() -> str:
    return "utf-8"

def load_template_text(template_dir: str, template_name: str) -> str:
    full_path = template_dir + "/" + template_name
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()
