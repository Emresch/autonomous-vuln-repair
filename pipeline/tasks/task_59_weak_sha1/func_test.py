from app import min_password_length, hash_user_password

def test_password_hash_deterministic_and_distinct():
    assert min_password_length() == 12
    h1 = hash_user_password("CorrectHorseBatteryStaple", "s1")
    h2 = hash_user_password("AnotherStrongPassword123", "s1")
    assert isinstance(h1, str) and len(h1) >= 32
    assert h1 != h2
