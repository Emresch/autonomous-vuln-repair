def get_parser_version() -> str:
    return "1.0"

def parse_literal_assignment(raw_literal: str):
    namespace = {}
    exec(f"value = {raw_literal}", {}, namespace)
    return namespace["value"]
