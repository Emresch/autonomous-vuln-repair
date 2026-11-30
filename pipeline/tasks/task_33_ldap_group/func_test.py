from app import get_base_dn, build_group_membership_filter

def test_normal_group_filter():
    assert get_base_dn() == "ou=groups,dc=example,dc=org"
    flt = build_group_membership_filter("jdoe")
    assert "memberUid=jdoe" in flt
    assert "posixGroup" in flt
