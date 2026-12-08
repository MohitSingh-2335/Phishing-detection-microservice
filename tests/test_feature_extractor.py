import math

from feature_extractor import (
    FEATURE_NAMES,
    calculate_entropy,
    canonicalize_url,
    extract_features,
    get_registered_domain,
)


def test_canonicalize_url_strips_scheme_www_and_trailing_slash():
    assert canonicalize_url("https://www.google.com/") == "google.com"
    assert canonicalize_url("http://www.example.com/login/") == "example.com/login"
    assert canonicalize_url("  https://github.com/MohitSingh-2335  ") == "github.com/MohitSingh-2335"


def test_get_registered_domain_handles_subdomains_cctlds_and_ipv4():
    assert get_registered_domain("https://mail.accounts.google.com/login") == "google.com"
    assert get_registered_domain("https://www.amazon.co.uk/dp/B09V3KXJPB") == "amazon.co.uk"
    assert get_registered_domain("http://192.168.1.50/bank/signin.php") == "192.168.1.50"


def test_extract_features_length_and_scheme_invariance():
    http_vec = extract_features("http://secure-paypal-login.xyz/account/verify")
    https_vec = extract_features("https://secure-paypal-login.xyz/account/verify")
    assert len(http_vec) == len(FEATURE_NAMES) == 21
    assert http_vec == https_vec


def test_extract_features_detects_ip_shortener_keywords_and_tld():
    ip_vec = dict(zip(FEATURE_NAMES, extract_features("http://192.168.1.50/bank/signin.php")))
    assert ip_vec["has_ip"] == 1
    assert ip_vec["suspicious_word_count"] >= 2

    phish_vec = dict(zip(FEATURE_NAMES, extract_features("https://secure-paypal-login.xyz/account/verify")))
    assert phish_vec["has_ip"] == 0
    assert phish_vec["has_suspicious_tld"] == 1
    assert phish_vec["host_dash_count"] == 2
    assert phish_vec["suspicious_word_count"] >= 3

    short_vec = dict(zip(FEATURE_NAMES, extract_features("https://bit.ly/3xYzAbC")))
    assert short_vec["is_shortened"] == 1


def test_extract_features_handles_malformed_ipv6_without_crashing():
    vec = extract_features("http://[invalid-ipv6/login")
    assert len(vec) == len(FEATURE_NAMES)
    assert all(math.isfinite(float(v)) for v in vec)
    assert calculate_entropy("") == 0.0
