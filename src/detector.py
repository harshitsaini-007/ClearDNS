import math
from collections import Counter
from src.allowlist import load_allowlist, split_domain


def calculate_entropy(text):
    le = len(text)
    if le == 0:
        return 0.0
    counts = Counter(text)
    entropy = 0.0
    for i in counts.values():
        probability = i / le
        entropy -= probability * math.log2(probability)

    return round(entropy, 2)

def analyze_single_query(query_name, record_type, allow_list):
    subdomain, parent_domain = split_domain(query_name)
    score = 0
    reasons = []
    if len(subdomain) >= 30:
        score += 25
        reasons.append(f"Very long subdomain ({len(subdomain)} chars) - may contain hidden data")
    elif len(subdomain) >= 18:
        score += 15
        reasons.append(f"Unusually long subdomain ({len(subdomain)} chars)")

    entropy = calculate_entropy(subdomain)
    if entropy >= 3.8:
        score += 30
        reasons.append(f"High randomness (entropy {entropy}) - looks like encoded data")
    elif 3.3 <= entropy <= 3.79:
        score += 15
        reasons.append(f"Moderate randomness in subdomain (entropy {entropy})")

    clean_type = record_type.strip().upper()
    if clean_type in {"TXT", "NULL", "CNAME"}:
        score += 15
        reasons.append(f"Suspicious record type ({clean_type}) often used for tunnelling")

    #Softallowlist
    if parent_domain in allow_list:
        score = max(0, score - 25)
        reasons.append(f"Trusted parent domain ({parent_domain}) - risk score reduced")

    return {
            "query" : query_name,
            "subdomain" : subdomain,
            "parent_domain" : parent_domain,
            "entropy" : entropy,
            "score" : score,
            "reasons" : reasons

    }






if __name__ == "__main__":
    allowlist = load_allowlist()

    test_cases = [("portal.college.edu.in", "A"),
                  ("d1a2b3c4x9m8n7p6q5r4s3.cloudfront.net", "A"),
                  ("a9f8x2k1p9m3q7z4w2e8r1t5y6u7i8o9.evil-tunnel.com", "TXT")

    ]

    for query, rtype in test_cases:
        result = analyze_single_query(query, rtype, allowlist)
        print(result)

