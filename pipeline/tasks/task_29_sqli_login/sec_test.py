from app import init_auth_db, authenticate_member

def test_sqli_auth_bypass_blocked():
    conn = init_auth_db()
    assert authenticate_member(conn, "admin' --", "wrong") is None
    assert authenticate_member(conn, "nobody", "' OR '1'='1") is None
