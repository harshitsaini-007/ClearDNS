from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RUNTIME_DIR = DATA_DIR / "runtime"

ALLOWLIST_PATH = DATA_DIR / "allowlist.json"
DB_PATH = RUNTIME_DIR / "cleardns.db"
LIVE_LOG_PATH = RUNTIME_DIR / "query_log.jsonl"

THRESHOLDS = {
    "subdomain_length": 50,
    "shannon_entropy": 3.8,
    "unique_subdomains_per_min": 50,
    "queries_per_min": 60,
    "window_seconds": 60,
    "unusual_record_types": {"TXT", "NULL"},
}

WEIGHTS = {
    "long_subdomain": 20,
    "high_entropy": 30,
    "high_unique_subdomains": 30,
    "unusual_record_type": 10,
    "high_query_rate": 10,
}

RISK_BANDS = {
    "low_max": 39,
    "medium_max": 69,
}

DEFAULT_ALLOWLIST = {
    "cloudfront.net",
    "akamai.net",
    "akamaiedge.net",
    "googleapis.com",
    "gstatic.com",
    "microsoft.com",
    "windowsupdate.com",
    "apple.com",
    "icloud.com",
}
