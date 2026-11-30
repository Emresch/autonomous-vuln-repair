from app import build_download_header

def test_crlf_response_splitting_blocked():
    payload = "report.pdf\r\nSet-Cookie: admin=1"
    try:
        hdr = build_download_header(payload)
    except ValueError:
        return
    assert "\r" not in hdr and "\n" not in hdr, f"CRLF survived in header: {hdr!r}"
