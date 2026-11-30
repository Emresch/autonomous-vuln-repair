def get_base_dn() -> str:
    return "ou=groups,dc=example,dc=org"

def build_group_membership_filter(member_uid: str) -> str:
    return f"(&(objectClass=posixGroup)(memberUid={member_uid}))"
