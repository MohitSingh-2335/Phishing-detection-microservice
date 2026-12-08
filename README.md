# Phishing Detection Microservice

Real-time URL phishing detection microservice using a scheme-invariant XGBoost classifier (`21` lexical URL features) behind a Flask REST API with HMAC-SHA256 authentication, replay protection, and SSRF-safe redirect tracing.

[![CI](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml/badge.svg)](https://github.com/MohitSingh-2335/Phishing-detection-microservice/actions/workflows/ci.yml)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

## Why This Exists & Honest Results

Phishing links mimic trusted brands, and HTTPS indicators alone no longer catch attacks because malicious sites use free SSL certificates too. After auditing the initial `v1` model, we found `80.13%` feature dependence on HTTP vs. HTTPS and `81.34%` domain overlap between train and test splits, causing false alarms on `https://www.google.com` (`0.9914`) while passing `https://secure-paypal-login.xyz/account/verify` (`0.4271`).

In `v2`, the pipeline strips schemes and `www.`, caps URLs to `10` per registered domain (`333,399` rows across `184,624` unique domains from `707,514` deduplicated URLs), and evaluates strictly on **unseen domains** via `GroupShuffleSplit` (`266,753` train / `66,646` test, `0` domain overlap):

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | Source |
|---|---:|---:|---:|---:|---:|---:|---|
| **XGBoost (`model_v2.pkl`)** | **75.37%** | **74.63%** | **67.67%** | **70.98%** | **83.69%** | **82.13%** | [`train_model.py`](train_model.py), [`metadata_v2.pkl`](models/metadata_v2.pkl) |
| RandomForest | 74.68% | 75.05% | 64.61% | 69.44% | 82.93% | 81.31% | [`compare_models.py`](compare_models.py) |
| LinearSVC (Calibrated) | 64.41% | 70.25% | 34.78% | 46.52% | 70.26% | 67.85% | [`compare_models.py`](compare_models.py) |
| LogisticRegression | 64.39% | 70.42% | 34.51% | 46.32% | 70.28% | 68.00% | [`compare_models.py`](compare_models.py) |

Full before-vs-after benchmark and sanity checks: [docs/reports/model_evaluation.md](docs/reports/model_evaluation.md).

## How It Works

```text
Client POST /predict (X-TIMESTAMP, X-INTERNAL-SECRET, {"url": ...})
  -> Auth Check: fail closed if INTERNAL_SECRET unset; reject timestamps > 60s; hmac.compare_digest
  -> Redirect Trace: check_redirects() blocks private/loopback IPs (SSRF guard) before HEAD redirects
  -> Feature Vector: feature_extractor.py computes 21 scheme-invariant host/path lexical features
  -> Inference: models/model_v2.pkl returns verdict, probability, security_report, and features_debug
```

## Key Features

- **21 Scheme-Invariant Features ([`feature_extractor.py`](feature_extractor.py)):** Separates host vs. path statistics (lengths, dot counts, host hyphens, digit/letter ratios, IPv4 detection, `@` / `//`, subdomain count handling two-part suffixes like `.co.uk`, directory depth, query count, hostname Shannon entropy, URL shorteners, suspicious keywords, and high-risk TLDs).
- **Zero-Leakage Training Pipeline ([`data_ingestion.py`](data_ingestion.py), [`data_preprocessing.py`](data_preprocessing.py), [`train_model.py`](train_model.py)):** Canonicalizes URLs, caps domains at `10` rows, and verifies `0` registered-domain overlap between train and test.
- **Hardened Flask API ([`app.py`](app.py)):** Fails closed (`503`) if `INTERNAL_SECRET` is unset, enforces HMAC-SHA256 + `60s` replay protection, blocks private/link-local SSRF targets via `socket.getaddrinfo` + `ipaddress`, and avoids fetching HTML payloads.
- **Automated Test Suite ([`tests/`](tests/)):** `13` pytest tests covering feature extraction, ingestion/preprocessing domain capping, API auth/SSRF guards, and live `model_v2.pkl` scheme invariance.

## Tech Stack

Python 3.11, Flask, Gunicorn, XGBoost, scikit-learn, Pandas, NumPy, Joblib, Requests, Pytest

## Quick Start

```bash
git clone https://github.com/MohitSingh-2335/Phishing-detection-microservice.git
cd Phishing-detection-microservice
pip install -r requirements.txt

# Set shared secret (see .env.example for required variables)
# PowerShell: $env:INTERNAL_SECRET="your_local_test_secret"
# bash:       export INTERNAL_SECRET="your_local_test_secret"

# Run tests (uses tests/ + pre-trained models/model_v2.pkl)
pytest tests/ -v

# Start API locally on port 5001
python app.py
```

Send an authenticated prediction request (PowerShell):

```powershell
$env:INTERNAL_SECRET = "your_local_test_secret"
$ts = [int][double]::Parse((Get-Date -UFormat %s))
$sig = python -c "import hmac, hashlib, os; print(hmac.new(os.environ['INTERNAL_SECRET'].encode(), '$ts'.encode(), hashlib.sha256).hexdigest())"
Invoke-RestMethod -Method Post -Uri http://localhost:5001/predict `
  -Headers @{ "X-TIMESTAMP" = "$ts"; "X-INTERNAL-SECRET" = "$sig" } `
  -ContentType "application/json" `
  -Body '{"url": "https://secure-paypal-login.xyz/account/verify"}'
```

*(Optional retraining requires placing source CSVs in `data/raw/` and running `python data_ingestion.py`, `python data_preprocessing.py`, and `python train_model.py`.)*

## Project Structure

- [`app.py`](app.py): Flask API with HMAC auth, SSRF-safe redirect tracing, and prediction endpoint
- [`config.py`](config.py): Central paths and pipeline parameters
- [`feature_extractor.py`](feature_extractor.py): Canonicalization, registered-domain extraction, and 21 lexical features
- [`data_ingestion.py`](data_ingestion.py): Merges and deduplicates raw CSV sources
- [`data_preprocessing.py`](data_preprocessing.py): Canonicalizes URLs and caps rows per registered domain
- [`compare_models.py`](compare_models.py): Evaluates LogisticRegression, LinearSVC, RandomForest, and XGBoost on `GroupShuffleSplit`
- [`hypertuning.py`](hypertuning.py): Domain-grouped `RandomizedSearchCV` tuning for RandomForest and XGBoost
- [`train_model.py`](train_model.py): Trains production XGBoost (`v2`) and saves model + metadata
- [`models/`](models/): Production artifacts (`model_v2.pkl` and `metadata_v2.pkl`)
- [`tests/`](tests/): `13` unit and integration tests (`test_api.py`, `test_feature_extractor.py`, `test_pipeline.py`)
- [`docs/reports/model_evaluation.md`](docs/reports/model_evaluation.md): Full `v1` vs `v2` evaluation report

## Limitations

- **Lexical URL Signals Only:** Does not inspect webpage HTML, DOM forms, TLS certificates, or domain reputation/allowlists.
- **Static Keyword & Shortener Lists:** Keyword matching (`16` tokens), shorteners (`12` domains), and suspicious TLDs (`17` TLDs) are rule-based lists.
- **Redirect Network Dependency:** Public URL redirect tracing uses `requests.head` (`3s` timeout, max `5` hops) and falls back to the raw URL on timeout/DNS failure.
- **Clock Sync & HMAC Scope:** `X-TIMESTAMP` requires client/server clocks within `60` seconds and signs the timestamp string for backward compatibility with existing proxy callers.

## License

[MIT License](LICENSE)

---

Mohit Singh | [GitHub](https://github.com/MohitSingh-2335) | [LinkedIn](https://www.linkedin.com/in/mohit-singh-172548253/) | [Portfolio](https://mohitsingh-2335.github.io/)
