from app import create_profiles_db, get_profile, update_user_bio

def test_normal_bio_update():
    conn = create_profiles_db()
    updated = update_user_bio(conn, "alice", "security researcher")
    assert updated == 1
    assert get_profile(conn, "alice") == ("alice", "security researcher", 0)
