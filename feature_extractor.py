import math
import re
from collections import Counter
from urllib.parse import urlsplit

SHORTENERS = {
    "bit.ly", "goo.gl", "shorte.st", "tinyurl.com", "tr.im", "is.gd",
    "cli.gs", "t.co", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
}

SUSPICIOUS_WORDS = (
    "login", "secure", "account", "update", "verify", "bank", "signin",
    "confirm", "wallet", "crypto", "free", "auth", "billing", "password",
    "webscr", "cmd",
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "tk", "ml", "ga", "cf", "gq", "pw", "buzz",
    "work", "click", "link", "site", "online", "icu", "live",
}

TWO_PART_SUFFIXES = {"co", "com", "org", "net", "gov", "edu", "ac"}

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "host_dot_count",
    "path_dot_count",
    "host_dash_count",
    "path_dash_count",
    "host_digit_count",
    "digit_ratio",
    "letter_ratio",
    "has_ip",
    "at_count",
    "double_slash",
    "subdomain_count",
    "dir_depth",
    "query_param_count",
    "host_entropy",
    "is_shortened",
    "suspicious_word_count",
    "has_suspicious_tld",
]

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def calculate_entropy(text: str) -> float:
    """Compute Shannon character entropy in bits."""
    if not text:
        return 0.0
    total = len(text)
    counts = Counter(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def canonicalize_url(raw_url: str) -> str:
    """Normalize URL string by stripping scheme, leading www., and trailing slashes."""
    url = str(raw_url).strip()
    lower = url.lower()
    if lower.startswith("https://"):
        url = url[8:]
    elif lower.startswith("http://"):
        url = url[7:]
    if url.lower().startswith("www."):
        url = url[4:]
    return url.rstrip("/")


def get_registered_domain(url: str) -> str:
    """Extract registered domain for group-based train/test splitting without leakage."""
    canon = canonicalize_url(url)
    host = canon.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0].lower()
    if IPV4_RE.match(host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[-2] in TWO_PART_SUFFIXES and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def extract_features(url: str) -> list:
    """Extract 21 scheme-invariant lexical and structural features from a URL."""
    canon = canonicalize_url(url)
    if not canon:
        return [0] * len(FEATURE_NAMES)

    try:
        parsed = urlsplit("http://" + canon)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
    except ValueError:
        host = canon.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].lower()
        path = ""
        query = ""

    path_and_query = path + (("?" + query) if query else "")
    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if parts else ""
    has_ip = 1 if IPV4_RE.match(host) else 0
    base_parts = 3 if (len(parts) >= 3 and parts[-2] in TWO_PART_SUFFIXES and len(parts[-1]) == 2) else 2
    subdomain_count = max(0, len(parts) - base_parts) if not has_ip else 0

    url_len = len(canon)
    digits_total = sum(ch.isdigit() for ch in canon)
    letters_total = sum(ch.isalpha() for ch in canon)
    lower_canon = canon.lower()

    return [
        url_len,
        len(host),
        len(path),
        len(query),
        host.count("."),
        path_and_query.count("."),
        host.count("-"),
        path_and_query.count("-"),
        sum(ch.isdigit() for ch in host),
        digits_total / url_len,
        letters_total / url_len,
        has_ip,
        canon.count("@"),
        path_and_query.count("//"),
        subdomain_count,
        len([seg for seg in path.split("/") if seg]),
        len(query.split("&")) if query else 0,
        calculate_entropy(host),
        1 if any(host == s or host.endswith("." + s) for s in SHORTENERS) else 0,
        sum(1 for word in SUSPICIOUS_WORDS if word in lower_canon),
        1 if tld in SUSPICIOUS_TLDS else 0,
    ]
