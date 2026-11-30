from app import get_corp_domain, is_valid_corp_email

def test_valid_and_invalid_emails():
    assert get_corp_domain() == "example.com"
    assert is_valid_corp_email("alice_99@example.com") is True
    assert is_valid_corp_email("not-an-email") is False
