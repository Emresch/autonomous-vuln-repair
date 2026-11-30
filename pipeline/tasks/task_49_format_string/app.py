SERVICE_INTERNAL_KEY = "CONFIDENTIAL_INTERNAL_VALUE_98765"

class AccountInfo:
    def __init__(self, username: str):
        self.username = username

def render_greeting_banner(user_template: str, account: AccountInfo) -> str:
    return user_template.format(account=account)
