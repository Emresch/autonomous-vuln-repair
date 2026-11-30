from app import setup_accounts_db, count_accounts, delete_account_by_email

def test_delete_single_account():
    conn = setup_accounts_db()
    deleted = delete_account_by_email(conn, "bob@corp.local")
    assert deleted == 1
    assert count_accounts(conn) == 2
