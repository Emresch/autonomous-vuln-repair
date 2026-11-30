from app import health_user_agent, proxy_health_check

def test_public_health_check():
    assert health_user_agent() == "AVR-HealthBot/1.0"
    res = proxy_health_check("https://93.184.216.34/health", opener=lambda u: "OK")
    assert res == "OK"
