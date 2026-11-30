import io
import json
import pickle

def serialize_preferences(prefs: dict) -> bytes:
    return json.dumps(prefs).encode("utf-8")

def load_cached_preferences(raw_bytes: bytes) -> dict:
    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return pickle.load(io.BytesIO(raw_bytes))
