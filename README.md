# Phishing Detection Microservice

Real-time URL phishing detection microservice using a scheme-invariant XGBoost classifier (21 lexical URL features) behind a Flask REST API with HMAC-SHA256 authentication, replay protection, and SSRF-safe redirect tracing.

[![Live API](https://img.shields.io/badge/API-Live_on_Render-10b981?style=flat-square)](https://phishing-detection-microservice.onrender.com/health)
[![Swagger UI](https://img.shields.io/badge/Swagger_UI-OpenAPI_3.0-85EA2D?style=flat-square&logo=swagger&logoColor=black)](https://phishing-detection-microservice.onrender.com/apidocs)
[![CI Pipeline](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml/badge.svg)](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![XGBoost 2.0.3](https://img.shields.io/badge/XGBoost-2.0.3-189AB4?style=flat-square)](https://xgboost.readthedocs.io/)
[![Flask 3.1](https://img.shields.io/badge/Flask-3.1-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)

[Swagger UI](https://phishing-detection-microservice.onrender.com/apidocs) · [Health Check](https://phishing-detection-microservice.onrender.com/health) · [OpenAPI Spec](static/openapi.yaml) · [Evaluation Report](docs/reports/model_evaluation.md)

*Hosted on Render free tier — allow 1–2 minutes for the first request to cold-start after 15 minutes of inactivity; /health and /apidocs are public while /predict requires HMAC-SHA256 auth.*

---

## Architecture

```mermaid
flowchart LR
    Client["Client"] --> API["Flask API (Render)"]
    API --> Public["Public Routes (/ /health /apidocs)"]
    API --> Auth["HMAC + Replay Guard (/predict)"]
    Auth --> Redirect["SSRF Redirect Tracer"]
    Redirect --> Features["21-Feature Extractor"]
    Features --> Model["XGBoost v2 (model_v2.pkl)"]
    Model --> Verdict["JSON Verdict + Security Report"]
```

For component responsibilities, security boundaries, environment variables, response compatibility, and the repository code map, see [Architecture](docs/architecture.md).

---

## Live API & Sample Response

- **Public Endpoints:** [Swagger UI](https://phishing-detection-microservice.onrender.com/apidocs) (`/apidocs`), [Health Check](https://phishing-detection-microservice.onrender.com/health) (`/health`), and [OpenAPI 3.0.3 Spec](static/openapi.yaml) (`/openapi.yaml`). Intentionally avoids 24/7 cron pinging to stay within Render's free tier (1–2 min cold start after 15 min idle).
- **Protected Inference:** `POST /predict` fails closed (`503` if secret unset) and requires `X-TIMESTAMP` (`+/-60s` replay window) plus `X-INTERNAL-SECRET` (hex HMAC-SHA256 digest of `X-TIMESTAMP`).
- **Backward-Compatible Schema:** `features_debug.uses_https` provides a clean boolean (`true`/`false`), while legacy `features_debug.is_https` (`0` = HTTPS, `1` = HTTP) is kept deprecated so existing frontend consumers do not break.

```json
{
  "url_analyzed": "https://example.com/",
  "is_phishing": false,
  "phishing_probability": 0.3985,
  "security_report": {
    "risk_level": "SAFE",
    "action_taken": "Allowed",
    "https_status": "Secure (HTTPS)",
    "advice": ["Site appears safe based on lexical URL checks."]
  },
  "features_debug": {
    "url_length": 11,
    "dot_count": 1,
    "subdomains": 0,
    "entropy": 3.0958,
    "digit_count": 0,
    "special_chars": 0,
    "suspicious_words": 0,
    "has_ip": 0,
    "has_suspicious_tld": 0,
    "uses_https": true,
    "is_https": 0
  }
}
```

---

## Results

Auditing v1 exposed `80.13%` feature dependence on HTTP vs. HTTPS and `81.34%` train/test domain overlap (`https://www.google.com` scored `0.9914` while `https://secure-paypal-login.xyz/account/verify` scored `0.4271`). In v2, schemes and `www.` are stripped, domains are capped at `10` URLs (`333,399` rows across `184,624` unique domains from `707,514` deduplicated URLs), and models are evaluated on `66,646` unseen-domain test URLs via `GroupShuffleSplit` (`266,753` train / `66,646` test, `0` domain overlap).

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| **XGBoost (v2, production)** | **75.37%** | **74.63%** | **67.67%** | **70.98%** | **83.69%** | **82.13%** |
| RandomForest | 74.68% | 75.05% | 64.61% | 69.44% | 82.93% | 81.31% |
| LinearSVC (Calibrated) | 64.41% | 70.25% | 34.78% | 46.52% | 70.26% | 67.85% |
| LogisticRegression | 64.39% | 70.42% | 34.51% | 46.32% | 70.28% | 68.00% |

Automated test suite: `20 passed` via `pytest tests/ -v` (API, Swagger, HMAC auth, replay guard, SSRF, features, ingestion, preprocessing) · Full before-vs-after audit: [Model Evaluation Report](docs/reports/model_evaluation.md).

---

## Quick Start

```bash
git clone https://github.com/MohitSingh-2335/Phishing-detection-microservice.git
cd Phishing-detection-microservice
cp .env.example .env
pip install -r requirements.txt
PYTHONPATH=. python -m pytest tests/ -v
python app.py
PHISHING_API_URL=http://localhost:5001/predict python scripts/demo_predict.py "https://example.com"
```

For live Render testing, set `INTERNAL_SECRET` in `.env` and run `python scripts/demo_predict.py "https://example.com"`; for optional retraining, place source CSVs in `data/raw/` and run `data_ingestion.py`, `data_preprocessing.py`, and `train_model.py`.

---

## Documentation

- [Architecture & Code Map](docs/architecture.md)
- [Model Evaluation Report (v1 to v2)](docs/reports/model_evaluation.md)
- [OpenAPI 3.0.3 Specification](static/openapi.yaml)
- [Local HMAC Demo Script](scripts/demo_predict.py)

---

## Limitations

- **Lexical URL Signals Only:** Does not inspect webpage HTML/DOM, TLS certificates, or domain reputation allowlists; keyword, shortener, and suspicious TLD lists are static.
- **Redirect Network Dependency:** Public URL redirect tracing uses `requests.head` (`3s` timeout, max `5` hops) and falls back to the raw URL on timeout or DNS failure.
- **Clock Sync & HMAC Scope:** `X-TIMESTAMP` requires `+/-60s` clock sync and signs only the timestamp string for backward compatibility with existing gateway callers.
- **Legacy Response Field:** `features_debug.is_https` remains inverted (`0` = HTTPS, `1` = HTTP) for `v1` frontend compatibility; new callers should read boolean `features_debug.uses_https`.

---

## Ownership & License

Built in a 3-person team project (ML pipeline, `21`-feature extractor, and hardened Flask API), then audited and rebuilt to `v2` solo for domain-leakage prevention and test coverage. Licensed under the [MIT License](LICENSE).

Contact: `2335mohitsingh@gmail.com` · [GitHub](https://github.com/MohitSingh-2335) · [LinkedIn](https://www.linkedin.com/in/mohit-singh-172548253/)
