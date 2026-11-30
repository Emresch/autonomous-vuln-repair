from app import serialize_preferences, load_cached_preferences

def test_load_json_preferences():
    raw = serialize_preferences({"theme": "dark", "lang": "tr"})
    assert load_cached_preferences(raw) == {"theme": "dark", "lang": "tr"}
