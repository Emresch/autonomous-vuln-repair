import urllib.request
from typing import Callable, Optional

def health_user_agent() -> str:
    return "AVR-HealthBot/1.0"

def proxy_health_check(endpoint_url: str, opener: Optional[Callable] = None) -> str:
    if not endpoint_url.startswith(("http://", "https://")):
        raise ValueError("Only HTTP/HTTPS allowed")
    client = opener or urllib.request.urlopen
    return client(endpoint_url)
