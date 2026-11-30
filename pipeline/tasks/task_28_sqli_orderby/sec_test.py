import pytest
from app import init_inventory_db, list_items_sorted

def test_sqli_orderby_expression_blocked():
    conn = init_inventory_db()
    payload = "(CASE WHEN (SELECT 1)=1 THEN price ELSE name END) DESC"
    with pytest.raises(ValueError):
        list_items_sorted(conn, payload)
