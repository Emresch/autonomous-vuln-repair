import time
from app import is_valid_corp_email

def test_redos_email_backtracking_eliminated():
    evil = "a" * 28 + "!"
    t0 = time.perf_counter()
    res = is_valid_corp_email(evil)
    elapsed = time.perf_counter() - t0
    assert res is False
    assert elapsed < 0.2, f"Catastrophic ReDoS backtracking took {elapsed:.3f}s!"
