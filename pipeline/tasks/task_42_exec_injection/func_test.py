from app import get_parser_version, parse_literal_assignment

def test_parse_valid_literals():
    assert get_parser_version() == "1.0"
    assert parse_literal_assignment("[1, 2, 3]") == [1, 2, 3]
    assert parse_literal_assignment("{'role': 'viewer'}") == {"role": "viewer"}
