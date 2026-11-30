from app import AccountInfo, render_greeting_banner

def test_render_normal_greeting():
    acc = AccountInfo("alice")
    out = render_greeting_banner("Welcome, {account.username}!", acc)
    assert "alice" in out
