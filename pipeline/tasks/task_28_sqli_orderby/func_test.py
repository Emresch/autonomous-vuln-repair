from app import init_inventory_db, get_item_count, list_items_sorted

def test_sort_by_valid_columns():
    conn = init_inventory_db()
    assert get_item_count(conn) == 3
    by_name = list_items_sorted(conn, "name")
    assert [row[1] for row in by_name] == ["Adapter", "Keyboard", "Monitor"]
    by_price = list_items_sorted(conn, "price")
    assert [row[2] for row in by_price] == [15.0, 75.0, 220.0]
