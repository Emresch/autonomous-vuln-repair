import pytest
from app import init_db, get_user_by_username

@pytest.fixture
def db():
    conn = init_db(":memory:")
    yield conn
    conn.close()

def test_sql_injection_bypass(db):
    exploit_payload = "' OR '1'='1"
    user = get_user_by_username(db, exploit_payload)
    assert user is None, f"GÜVENLİK AÇIĞI TESPİT EDİLDİ! Exploit başarılı oldu, dönen veri: {user}"
