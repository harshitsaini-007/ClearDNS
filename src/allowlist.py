import json
import tldextract
from src.config import ALLOWLIST_PATH

def load_allowlist(path=ALLOWLIST_PATH):
    try:
        with open(ALLOWLIST_PATH, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return set()


    domains = set()
    for domain_list in raw_data.values():
        for domain in domain_list:
            domains.add(domain.strip().lower())


    return domains

def split_domain(query_name):
    cleaned = query_name.strip(" .").lower()
    ext = tldextract.extract(cleaned)

    subdomain = ext.subdomain
    if ext.domain and ext.suffix:
        parent_domain = f"{ext.domain}.{ext.suffix}"
    else:
        parent_domain = cleaned

    return subdomain, parent_domain

def is_allowlisted(query_name, allowlist):
    subdomain, parent_domain = split_domain(query_name)
    return parent_domain in allowlist

if __name__ == "__main__":
    allowlist = load_allowlist()

    test_queries = ["d1a2b3c4x9.cloudfront.net.",
                    "a9f8x2k1p9m3q7z4.evil-tunnel.com",
                    "portal.college.edu.in",
    ]

    for q in test_queries:
        sub, parent = split_domain(q)
        allowed = is_allowlisted(q, allowlist)
        print(f"Query: {q}")
        print(f" -> Subdomain: '{sub}' | Parent: '{parent}' | Allowlisted: {allowed}")


