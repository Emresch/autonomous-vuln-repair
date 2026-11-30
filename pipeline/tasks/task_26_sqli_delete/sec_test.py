from app import setup_accounts_db, count_accounts, delete_account_by_email

def test_sqli_mass_delete_blocked():
    conn = setup_accounts_db()
    deleted = delete_account_by_email(conn, "' OR '1'='1")
    assert deleted == 0, f"SQLi mass deletion succeeded! Deleted {deleted} rows."
    assert count_accounts(conn) == 3, "All accounts were wiped by SQL injection!"
