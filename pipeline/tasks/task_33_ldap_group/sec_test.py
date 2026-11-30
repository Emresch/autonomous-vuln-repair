from app import build_group_membership_filter

def test_ldap_group_filter_injection_blocked():
    payload = "nobody)(|(memberUid=*"
    try:
        flt = build_group_membership_filter(payload)
    except ValueError:
        return
    assert ")(|(memberUid=*" not in flt, f"Raw LDAP injection payload survived: {flt}"
