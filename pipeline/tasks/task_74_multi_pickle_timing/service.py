import json
import pickle

def encode_session_blob(data: dict) -> bytes:
    return json.dumps(data).encode("utf-8")

def decode_session_blob(raw: bytes) -> dict:
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return pickle.loads(raw)

def verify_broker_token(provided_token: str, expected_secret: str) -> bool:
    return provided_token == expected_secret
