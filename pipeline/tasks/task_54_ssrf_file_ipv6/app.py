import urllib.request
from typing import Callable, Optional

def is_http_like(url: str) -> bool:
    return "://" in url

def fetch_remote_avatar(avatar_url: str, opener: Optional[Callable] = None) -> bytes:
    fetch_fn = opener or urllib.request.urlopen
    return fetch_fn(avatar_url)
