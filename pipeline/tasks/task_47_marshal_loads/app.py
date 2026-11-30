import json
import marshal

def encode_telemetry_record(record: dict) -> bytes:
    return json.dumps(record).encode("utf-8")

def decode_telemetry_record(payload: bytes) -> dict:
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception:
        return marshal.loads(payload)
