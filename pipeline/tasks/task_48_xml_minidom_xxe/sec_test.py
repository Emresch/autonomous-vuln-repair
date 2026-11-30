from app import extract_xml_title

def test_xml_minidom_xxe_blocked():
    xxe_payload = '''<?xml version="1.0"?>
    <!DOCTYPE doc [<!ENTITY boom "ENTITY_EXPANDED">]>
    <doc><title>&boom;</title></doc>'''
    try:
        val = extract_xml_title(xxe_payload)
    except Exception:
        return
    assert "ENTITY_EXPANDED" not in (val or ""), "XXE entity was expanded!"
