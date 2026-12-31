import hashlib
import hmac
import ipaddress
import math
import os
import socket
import time
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import requests
from flask import Flask, Response, jsonify, request, send_from_directory

import config
from feature_extractor import FEATURE_NAMES, extract_features

app = Flask(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SWAGGER_UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Phishing Detection Microservice API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.36.0/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5.36.0/swagger-ui-bundle.js"></script>
  <script>
    window.ui = SwaggerUIBundle({
      url: "/openapi.yaml",
      dom_id: "#swagger-ui",
      validatorUrl: null
    });
  </script>
</body>
</html>
"""

MAX_REDIRECT_HOPS = 5
REQUEST_TIMEOUT_SECONDS = 3
REPLAY_WINDOW_SECONDS = 60


def get_internal_secret() -> str:
    """Read shared HMAC secret from environment without any hardcoded fallback."""
    return (os.environ.get("INTERNAL_SECRET") or os.environ.get("MOHIT_SHARED_SECRET") or "").strip()


def load_active_model(model_path=None):
    """Load serialized classifier from config path if present on disk."""
    path = model_path or os.environ.get("MODEL_PATH") or config.ACTIVE_MODEL_PATH
    if os.path.exists(path):
        loaded = joblib.load(path)
        print(f"Model loaded successfully from {path}.")
        return loaded
    print(f"WARNING: Model not found at {path}. Run train_model.py first.")
    return None


model = load_active_model()


def _is_public_host(hostname: str) -> bool:
    """Return True only if hostname resolves exclusively to public, routable IPs."""
    if not hostname or hostname.lower() == "localhost":
        return False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False

    for item in addr_info:
        ip_str = item[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return False
    return bool(addr_info)


def check_redirects(url: str) -> str:
    """Follow HTTP redirects for public URLs while blocking SSRF to private hosts."""
    target = url.strip()
    if "://" not in target:
        target = "https://" + target

    try:
        parsed = urlsplit(target)
    except ValueError:
        return url

    if parsed.scheme.lower() not in {"http", "https"} or not _is_public_host(parsed.hostname or ""):
        return url

    session = requests.Session()
    session.max_redirects = MAX_REDIRECT_HOPS
    try:
        response = session.head(target, allow_redirects=True, timeout=REQUEST_TIMEOUT_SECONDS)
        final_parsed = urlsplit(response.url)
        if final_parsed.scheme.lower() in {"http", "https"} and _is_public_host(final_parsed.hostname or ""):
            return response.url
    except requests.RequestException:
        return url
    except ValueError:
        return url
    return url


def generate_security_report(url: str, is_phishing: bool, prob: float) -> dict:
    """Build structured risk verdict and plain-text security guidance."""
    is_https = url.lower().startswith("https://")
    report = {
        "risk_level": "SAFE",
        "action_taken": "Allowed",
        "https_status": "Secure (HTTPS)" if is_https else "Not Secure (HTTP)",
        "advice": [],
    }

    if is_phishing:
        report["risk_level"] = "CRITICAL"
        report["action_taken"] = "Blocked"
        report["advice"].append("Do not click. This URL matches known phishing patterns.")
    elif prob > 0.4:
        report["risk_level"] = "MODERATE"
        report["action_taken"] = "Warning"
        report["advice"].append("Proceed with caution. Elevated suspicion score.")
    else:
        report["advice"].append("Site appears safe based on lexical URL checks.")

    if not is_https:
        report["advice"].append("Warning: Connection is not encrypted (HTTP).")

    return report


@app.route("/", methods=["GET"])
def home():
    return "Phishing Detection Microservice is Active."


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "service": "Phishing Detection Microservice",
        "status": "ok",
        "model_loaded": model is not None,
    })


@app.route("/openapi.yaml", methods=["GET"])
def openapi_spec():
    return send_from_directory(STATIC_DIR, "openapi.yaml", mimetype="text/yaml")


@app.route("/apidocs", methods=["GET"])
def apidocs():
    return Response(SWAGGER_UI_HTML, status=200, mimetype="text/html")


@app.route("/predict", methods=["POST"])
def predict():
    secret_key = get_internal_secret()
    if not secret_key:
        return jsonify({"error": "Server authentication secret is not configured"}), 503

    received_signature = request.headers.get("X-INTERNAL-SECRET")
    timestamp_str = request.headers.get("X-TIMESTAMP")
    if not timestamp_str or not received_signature:
        return jsonify({"error": "Missing Security Headers"}), 401

    try:
        request_time = float(timestamp_str)
    except ValueError:
        return jsonify({"error": "Invalid Timestamp"}), 400

    if not math.isfinite(request_time) or abs(time.time() - request_time) > REPLAY_WINDOW_SECONDS:
        return jsonify({"error": "Request Expired (Replay Attack)"}), 401

    expected_signature = hmac.new(
        secret_key.encode(),
        timestamp_str.encode(),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected_signature, received_signature):
        return jsonify({"error": "Unauthorized Access"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("url"), str) or not data["url"].strip():
        return jsonify({"error": "No URL provided"}), 400

    if model is None:
        return jsonify({"error": "Model not loaded"}), 500

    raw_url = data["url"].strip()
    final_url = check_redirects(raw_url)
    features = extract_features(final_url)
    features_array = np.array(features, dtype=np.float32).reshape(1, -1)

    prediction = model.predict(features_array)[0]
    phishing_index = list(model.classes_).index(1)
    probability = float(model.predict_proba(features_array)[0][phishing_index])
    is_phishing = bool(prediction == 1)

    feat_map = dict(zip(FEATURE_NAMES, features))
    security_report = generate_security_report(final_url, is_phishing, probability)
    uses_https = final_url.lower().startswith("https://")
    is_not_https = 0 if uses_https else 1
    total_digits = sum(ch.isdigit() for ch in final_url)

    return jsonify({
        "url_analyzed": final_url,
        "is_phishing": is_phishing,
        "phishing_probability": round(probability, 4),
        "security_report": security_report,
        "features_debug": {
            "url_length": feat_map["url_length"],
            "dot_count": feat_map["host_dot_count"] + feat_map["path_dot_count"],
            "is_https": is_not_https,  # Deprecated legacy v1 inverted key (0=HTTPS, 1=HTTP); preserved for frontend compatibility.
            "uses_https": uses_https,
            "digit_count": total_digits,
            "special_chars": feat_map["at_count"] + feat_map["host_dash_count"],
            "subdomains": feat_map["subdomain_count"],
            "entropy": round(feat_map["host_entropy"], 4),
            "suspicious_words": feat_map["suspicious_word_count"],
            "has_ip": feat_map["has_ip"],
            "has_suspicious_tld": feat_map["has_suspicious_tld"],
        },
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    app.run(host="0.0.0.0", port=port)
