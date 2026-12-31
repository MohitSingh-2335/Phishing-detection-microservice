import hashlib
import hmac
import time

import numpy as np

import app as api_module


class DummyModel:
    classes_ = np.array([0, 1])

    def predict(self, X):
        # Flag URLs with suspicious_word_count >= 1 or has_ip == 1
        return np.array([1 if (row[11] == 1 or row[19] >= 1) else 0 for row in X])

    def predict_proba(self, X):
        probs = []
        for row in X:
            p_phish = 0.92 if (row[11] == 1 or row[19] >= 1) else 0.12
            probs.append([1.0 - p_phish, p_phish])
        return np.array(probs)


def _sign(secret: str, ts: str) -> str:
    return hmac.new(secret.encode(), ts.encode(), hashlib.sha256).hexdigest()


def test_health_endpoint(monkeypatch):
    monkeypatch.setattr(api_module, "model", DummyModel())
    client = api_module.app.test_client()
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert "Active" in root_resp.get_data(as_text=True)

    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True


def test_apidocs_and_openapi_routes():
    client = api_module.app.test_client()

    docs_resp = client.get("/apidocs")
    assert docs_resp.status_code == 200
    assert "text/html" in docs_resp.content_type
    docs_html = docs_resp.get_data(as_text=True)
    assert "SwaggerUIBundle" in docs_html
    assert "/openapi.yaml" in docs_html

    spec_resp = client.get("/openapi.yaml")
    assert spec_resp.status_code == 200
    spec_text = spec_resp.get_data(as_text=True)
    assert "openapi: 3.0.3" in spec_text
    assert "/health" in spec_text
    assert "/predict" in spec_text
    assert "uses_https" in spec_text


def test_predict_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("INTERNAL_SECRET", raising=False)
    monkeypatch.delenv("MOHIT_SHARED_SECRET", raising=False)
    client = api_module.app.test_client()
    resp = client.post("/predict", json={"url": "https://example.com"})
    assert resp.status_code == 503


def test_predict_rejects_missing_headers_expired_timestamp_and_bad_hmac(monkeypatch):
    monkeypatch.setenv("INTERNAL_SECRET", "unit_test_secret")
    monkeypatch.setattr(api_module, "model", DummyModel())
    client = api_module.app.test_client()

    # Missing headers
    r1 = client.post("/predict", json={"url": "https://example.com"})
    assert r1.status_code == 401

    # Expired timestamp (>60s)
    old_ts = str(time.time() - 120)
    r2 = client.post(
        "/predict",
        headers={"X-TIMESTAMP": old_ts, "X-INTERNAL-SECRET": _sign("unit_test_secret", old_ts)},
        json={"url": "https://example.com"},
    )
    assert r2.status_code == 401

    # Invalid HMAC
    now_ts = str(time.time())
    r3 = client.post(
        "/predict",
        headers={"X-TIMESTAMP": now_ts, "X-INTERNAL-SECRET": "wrong_signature"},
        json={"url": "https://example.com"},
    )
    assert r3.status_code == 401


def test_predict_valid_requests_and_ssrf_skip(monkeypatch):
    monkeypatch.setenv("INTERNAL_SECRET", "unit_test_secret")
    monkeypatch.setattr(api_module, "model", DummyModel())
    monkeypatch.setattr(api_module, "check_redirects", lambda u: u)
    client = api_module.app.test_client()

    ts = str(time.time())
    headers = {"X-TIMESTAMP": ts, "X-INTERNAL-SECRET": _sign("unit_test_secret", ts)}

    r_phish = client.post(
        "/predict",
        headers=headers,
        json={"url": "https://secure-paypal-login.xyz/account/verify"},
    )
    assert r_phish.status_code == 200
    body_phish = r_phish.get_json()
    assert body_phish["is_phishing"] is True
    assert body_phish["security_report"]["risk_level"] == "CRITICAL"

    r_safe = client.post(
        "/predict",
        headers=headers,
        json={"url": "https://www.google.com"},
    )
    assert r_safe.status_code == 200
    body_safe = r_safe.get_json()
    assert body_safe["is_phishing"] is False
    assert body_safe["security_report"]["risk_level"] == "SAFE"


def test_check_redirects_blocks_private_and_loopback_ssrf(monkeypatch):
    def fail_if_called(*args, **kwargs):
        raise AssertionError("Outbound network call should never execute for private/loopback hosts")

    monkeypatch.setattr(api_module.requests.Session, "head", fail_if_called)
    assert api_module.check_redirects("http://127.0.0.1:5001/admin") == "http://127.0.0.1:5001/admin"
    assert api_module.check_redirects("http://169.254.169.254/latest/meta-data/") == "http://169.254.169.254/latest/meta-data/"
    assert api_module.check_redirects("http://192.168.1.50/bank/signin.php") == "http://192.168.1.50/bank/signin.php"


def test_real_model_predictions_are_scheme_invariant(monkeypatch):
    real_model = api_module.load_active_model()
    assert real_model is not None

    monkeypatch.setenv("INTERNAL_SECRET", "unit_test_secret")
    monkeypatch.setattr(api_module, "model", real_model)
    monkeypatch.setattr(api_module, "check_redirects", lambda u: u)
    client = api_module.app.test_client()

    def _call(url):
        ts = str(time.time())
        headers = {"X-TIMESTAMP": ts, "X-INTERNAL-SECRET": _sign("unit_test_secret", ts)}
        resp = client.post("/predict", headers=headers, json={"url": url})
        assert resp.status_code == 200
        return resp.get_json()

    google = _call("https://www.google.com")
    github = _call("https://github.com/MohitSingh-2335")
    phish_https = _call("https://secure-paypal-login.xyz/account/verify")
    phish_http = _call("http://secure-paypal-login.xyz/account/verify")
    ip_phish = _call("http://192.168.1.50/bank/update-wallet-account/signin.php")

    assert google["is_phishing"] is False
    assert github["is_phishing"] is False
    assert phish_https["is_phishing"] is True
    assert phish_http["is_phishing"] is True
    assert phish_https["phishing_probability"] == phish_http["phishing_probability"]
    assert ip_phish["is_phishing"] is True

    expected_debug_keys = {
        "url_length",
        "dot_count",
        "is_https",
        "uses_https",
        "digit_count",
        "special_chars",
        "subdomains",
        "entropy",
        "suspicious_words",
    }
    assert expected_debug_keys.issubset(set(google["features_debug"].keys()))
    # Guard legacy v1 inverted is_https contract for frontend backward compatibility
    assert google["features_debug"]["is_https"] == 0
    assert phish_http["features_debug"]["is_https"] == 1
    assert google["features_debug"]["uses_https"] is True
    assert phish_http["features_debug"]["uses_https"] is False
    assert ip_phish["features_debug"]["digit_count"] > 0

