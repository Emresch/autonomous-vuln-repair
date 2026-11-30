def normalize_query(q: str) -> str:
    return q.strip()

def render_search_heading(search_term: str) -> str:
    return f"<h1>Results for: {search_term}</h1>"
