from app import default_flags, parse_feature_flags

def test_parse_valid_flags():
    assert default_flags() == {"dark_mode": False}
    assert parse_feature_flags("{'beta': True, 'limit': 10}") == {"beta": True, "limit": 10}
