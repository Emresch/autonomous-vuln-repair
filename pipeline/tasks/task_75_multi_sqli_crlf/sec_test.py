from service import init_reports_db, fetch_report_row, format_export_header

def test_export_sqli_and_crlf_blocked():
    conn = init_reports_db()
    assert fetch_report_row(conn, "' OR '1'='1") is None, "SQLi succeeded!"
    try:
        hdr = format_export_header("q1.csv\r\nX-Injected: true")
    except ValueError:
        return
    assert "\r" not in hdr and "\n" not in hdr, f"CRLF survived: {hdr!r}"
