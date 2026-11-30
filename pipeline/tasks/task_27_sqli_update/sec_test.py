from app import create_profiles_db, get_profile, update_user_bio

def test_sqli_privilege_escalation_blocked():
    conn = create_profiles_db()
    update_user_bio(conn, "alice", "pwned', is_admin = 1 --")
    profile = get_profile(conn, "alice")
    assert profile is not None
    assert profile[2] == 0, "SQLi escalated alice to is_admin=1!"
