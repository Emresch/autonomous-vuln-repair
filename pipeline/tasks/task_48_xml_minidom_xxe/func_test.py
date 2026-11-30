from app import is_xml_document, extract_xml_title

def test_extract_valid_title():
    xml = "<doc><title>Security Report</title></doc>"
    assert is_xml_document(xml) is True
    assert extract_xml_title(xml) == "Security Report"
