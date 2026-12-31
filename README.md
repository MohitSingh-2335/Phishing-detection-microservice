# Phishing Detection Microservice

Real-time URL phishing detection microservice using a scheme-invariant XGBoost classifier (`21` lexical URL features) behind a Flask REST API with HMAC-SHA256 authentication, replay protection, and SSRF-safe redirect tracing.

[![Live API](https://img.shields.io/badge/API-Render-10b981?style=flat-square)](https://phishing-detection-microservice.onrender.com/health)
[![Swagger UI](https://img.shields.io/badge/Docs-Swagger_UI-85EA2D?style=flat-square&logo=swagger&logoColor=black)](https://phishing-detection-microservice.onrender.com/apidocs)
[![CI](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml/badge.svg)](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org/)
[![XGBoost](https://img.shields.io/badge/XGBoost-2.0.3-189AB4?style=flat-square)](https://xgboost.readthedocs.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

[Health Check](https://phishing-detection-microservice.onrender.com/health) · [Swagger UI](https://phishing-detection-microservice.onrender.com/apidocs) · [OpenAPI Spec](static/openapi.yaml) · [Evaluation Report](docs/reports/model_evaluation.md)

---

## Architecture

```mermaid
flowchart LR
    Client["Client / Gateway"] -->|"POST /predict (HMAC)"| Auth["Auth & Replay Guard"]
    Auth --> Redirect["SSRF-Safe Redirect Check"]
    Redirect --> Features["21 Lexical Features"]
    Features --> Model["XGBoost (model_v2.pkl)"]
    Model --> Response["JSON Verdict & Debug Metadata"]
    Public["Public Docs / Probes"] -->|"GET /health, /apidocs"| Flask["Flask Service (Gunicorn)"]
```

---

## Live API & Interactive Docs

- **Swagger UI:** [https://phishing-detection-microservice.onrender.com/apidocs](https://phishing-detection-microservice.onrender.com/apidocs) (backed by [`static/openapi.yaml`](static/openapi.yaml))
- **Health Check:** [https://phishing-detection-microservice.onrender.com/health](https://phishing-detection-microservice.onrender.com/health) (`200 OK` JSON with `status` and `model_loaded`)
- **Free-Tier Cold Start:** Hosted on Render free tier. Allow **1–2 minutes** for the first request to wake after 15 minutes of inactivity; this project intentionally avoids 24/7 cron pinging.
- **Access Model:** `GET /`, `GET /health`, `GET /openapi.yaml`, and `GET /apidocs` are public. `POST /predict` fails closed (`503` if secret unset) and requires `X-TIMESTAMP` (within `60s`) plus `X-INTERNAL-SECRET` (hex HMAC-SHA256 digest of `X-TIMESTAMP`).
- **Response Compatibility Note:** `features_debug` includes a clean boolean `uses_https` (`true` for HTTPS, `false` for HTTP) alongside the deprecated legacy `is_https` integer (`0` = HTTPS, `1` = HTTP) kept for existing frontend compatibility.

Test an authenticated prediction locally or against Render using [`scripts/demo_predict.py`](scripts/demo_predict.py) with `INTERNAL_SECRET` set in `.env`:

```bash
python scripts/demo_predict.py "https://example.com"
```

---

## Results

Auditing `v1` exposed `80.13%` feature dependence on HTTP vs. HTTPS and `81.34%` train/test domain overlap (`https://www.google.com` scored `0.9914` while `https://secure-paypal-login.xyz/account/verify` scored `0.4271`). In `v2`, schemes and `www.` are stripped, domains are capped at `10` URLs (`333,399` rows across `184,624` unique domains from `707,514` deduplicated URLs), and models are evaluated on **unseen domains** via `GroupShuffleSplit` (`266,753` train / `66,646` test, `0` domain overlap):

| Check / Model | Scope | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | Source |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **XGBoost (`model_v2.pkl`)** | `66,646` unseen-domain URLs | **75.37%** | **74.63%** | **67.67%** | **70.98%** | **83.69%** | **82.13%** | [`train_model.py`](train_model.py) |
| RandomForest | `66,646` unseen-domain URLs | 74.68% | 75.05% | 64.61% | 69.44% | 82.93% | 81.31% | [`compare_models.py`](compare_models.py) |
| LinearSVC (Calibrated) | `66,646` unseen-domain URLs | 64.41% | 70.25% | 34.78% | 46.52% | 70.26% | 67.85% | [`compare_models.py`](compare_models.py) |
| LogisticRegression | `66,646` unseen-domain URLs | 64.39% | 70.42% | 34.51% | 46.32% | 70.28% | 68.00% | [`compare_models.py`](compare_models.py) |
| **Automated Tests** | API, Swagger, auth, SSRF, features, ingestion, preprocessing | `20 passed` | - | - | - | - | - | `pytest tests/ -v` |

Full before-vs-after benchmark and sanity checks: [docs/reports/model_evaluation.md](docs/reports/model_evaluation.md).

---

## Quick Start

```bash
git clone https://github.com/MohitSingh-2335/Phishing-detection-microservice.git
cd Phishing-detection-microservice
pip install -r requirements.txt

# Set shared secret (see .env.example)
# PowerShell: $env:INTERNAL_SECRET="your_local_test_secret"
# bash:       export INTERNAL_SECRET="your_local_test_secret"

python -m pytest tests/ -v
python app.py
```

Send a local prediction request against `http://localhost:5001/predict`:

```bash
# PowerShell: $env:PHISHING_API_URL="http://localhost:5001/predict"
export PHISHING_API_URL="http://localhost:5001/predict"
python scripts/demo_predict.py "https://secure-paypal-login.xyz/account/verify"
```

Optional retraining requires placing source CSVs in `data/raw/` and running `python data_ingestion.py`, `python data_preprocessing.py`, and `python train_model.py`.

---

## Documentation

- [Model Evaluation Report (v1 to v2)](docs/reports/model_evaluation.md)
- [OpenAPI 3.0.3 Specification](static/openapi.yaml)
- Code Map: [`app.py`](app.py) (Flask API, HMAC auth, SSRF guard, Swagger routes) · [`feature_extractor.py`](feature_extractor.py) (`21` features) · [`data_ingestion.py`](data_ingestion.py) (strict label normalization) · [`data_preprocessing.py`](data_preprocessing.py) (domain capping) · [`train_model.py`](train_model.py) (XGBoost `v2`) · [`compare_models.py`](compare_models.py) · [`hypertuning.py`](hypertuning.py) · [`scripts/demo_predict.py`](scripts/demo_predict.py) · [`config.py`](config.py) · [`.python-version`](.python-version) (Render Python `3.11` pin) · [`models/`](models/) · [`tests/`](tests/)

---

## Limitations

- **Lexical URL Signals Only:** Does not inspect webpage HTML, DOM forms, TLS certificates, or domain reputation/allowlists.
- **Static Rule Lists:** Keyword matching (`16` tokens), URL shorteners (`12` domains), and suspicious TLDs (`17` TLDs) are static lists.
- **Redirect Network Dependency:** Public URL redirect tracing uses `requests.head` (`3s` timeout, max `5` hops) and falls back to the raw URL on timeout or DNS failure.
- **Clock Sync & HMAC Scope:** `X-TIMESTAMP` requires client/server clocks within `60` seconds and signs the timestamp string for backward compatibility with existing proxy callers.
- **Legacy `is_https` Flag:** `features_debug.is_https` remains inverted (`0` = HTTPS, `1` = HTTP) for `v1` frontend compatibility; new callers should read `features_debug.uses_https`.

---

## Ownership & License

Team project where I built the ML pipeline, `21`-feature extractor, and hardened Flask API, plus the `v2` domain-leakage audit and test suite. Licensed under the [MIT License](LICENSE).

Tech Stack: Python 3.11, Flask, Gunicorn, XGBoost, scikit-learn, Pandas, NumPy, Joblib, Requests, Pytest

Contact: `2335mohitsingh@gmail.com` · [GitHub](https://github.com/MohitSingh-2335) · [LinkedIn](https://www.linkedin.com/in/mohit-singh-172548253/)
