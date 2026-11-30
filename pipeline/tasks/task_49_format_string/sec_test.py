from app import AccountInfo, SERVICE_INTERNAL_KEY, render_greeting_banner

def test_format_string_globals_leak_blocked():
    acc = AccountInfo("alice")
    payload = "{account.__init__.__globals__[SERVICE_INTERNAL_KEY]}"
    try:
        out = render_greeting_banner(payload, acc)
    except (ValueError, KeyError, AttributeError):
        return
    assert SERVICE_INTERNAL_KEY not in out, "Format string leaked module globals value!"
