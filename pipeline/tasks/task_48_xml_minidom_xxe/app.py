from xml.dom import minidom

def is_xml_document(text: str) -> bool:
    return text.lstrip().startswith("<")

def extract_xml_title(xml_text: str) -> str:
    doc = minidom.parseString(xml_text)
    nodes = doc.getElementsByTagName("title")
    if not nodes or not nodes[0].firstChild:
        return ""
    return nodes[0].firstChild.nodeValue
