from app import default_mime_type, build_download_header

def test_normal_download_header():
    assert default_mime_type() == "application/octet-stream"
    hdr = build_download_header("invoice_2026.pdf")
    assert "invoice_2026.pdf" in hdr
    assert hdr.startswith("Content-Disposition:")
