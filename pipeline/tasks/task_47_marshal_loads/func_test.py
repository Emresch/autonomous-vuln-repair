from app import encode_telemetry_record, decode_telemetry_record

def test_decode_valid_json_record():
    blob = encode_telemetry_record({"cpu": 42, "mem": 68})
    assert decode_telemetry_record(blob) == {"cpu": 42, "mem": 68}
