from app import otp_ttl_seconds, generate_mfa_otp

def test_otp_format():
    assert otp_ttl_seconds() == 300
    code = generate_mfa_otp(6)
    assert len(code) == 6 and code.isdigit()
