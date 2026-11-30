import random
import string

def key_namespace() -> str:
    return "avr_live"

def mint_api_key(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choices(alphabet, k=length))
