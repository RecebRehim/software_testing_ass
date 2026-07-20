"""Shared configuration for the domain similarity checker."""

LEGIT_FILE = "legit_domains.txt"
SUSPICIOUS_FILE = "suspicious_domains.txt"
REPORT_FILE = "report.csv"

# Similarity floor for Levenshtein match (percent).
# Short cores need a higher bar — see compare_domain().
MIN_SIMILARITY = 70.0
# Below this core length, require near-exact match to avoid "ab"≈"ac" noise.
SHORT_CORE_LEN = 5
SHORT_CORE_MIN_SIMILARITY = 85.0

# Keyword / leetspeak scoring
MIN_KEYWORD_LEN = 5

# Unambiguous leet replacements. '1' is ambiguous (i vs l) —
# leet_variants() expands both readings.
LEET_MAP_COMMON = str.maketrans({
    "0": "o", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s", "!": "i",
})

MAX_CONCURRENT_DNS = 50
MAX_CONCURRENT_HTTP = 50
DNS_TIMEOUT = 3
HTTP_TIMEOUT = 5

# Length band for fuzzy candidates: skip cores far from query length.
LENGTH_BAND = 3

PARKING_INDICATORS = [
    "sedo.com", "sedoparking.com", "godaddy.com", "dan.com",
    "above.com", "parkingcrew.net", "bodis.com", "uniregistry.com",
    "afternic.com", "hugedomains.com",
]

PARKING_BODY_SNIPPETS = [
    "this domain is for sale",
    "buy this domain",
    "parked domain",
    "domain parking",
    "related searches",
]

# Cheap / spam-prone TLDs
EXCLUDED_TLDS = {
    "xyz", "shop", "top", "club", "work", "click", "link", "buzz",
    "monster", "sbs", "cyou", "rest", "quest", "icu", "live", "fit",
    "mom", "cfd", "cc", "pw", "gq", "cf", "ml", "ga", "tk", "bond",
    "beauty", "surf", "lol", "loan", "win", "stream", "science",
    "men", "party", "review", "trade", "date", "download",
    "accountant", "bid", "racing", "vip", "wang", "bar",
}
