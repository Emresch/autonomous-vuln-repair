from service import init_reports_db, fetch_report_row, format_export_header

def test_export_normal():
    conn = init_reports_db()
    assert fetch_report_row(conn, "Q1") == (1, "Q1", "Revenue Up")
    assert "q1.csv" in format_export_header("q1.csv")
