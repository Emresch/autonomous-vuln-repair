from app import init_auth_db, normalize_username, authenticate_member

def test_valid_and_invalid_login():
    conn = init_auth_db()
    assert normalize_username(" Admin ") == "admin"
    assert authenticate_member(conn, "admin", "9482") == "admin"
    assert authenticate_member(conn, "admin", "0000") is None
