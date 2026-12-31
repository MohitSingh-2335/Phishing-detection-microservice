# Phishing Detection Microservice Architecture & Code Map

This document explains how the microservice works across its offline ML pipeline and live Flask inference API, documents its security boundaries and v1 frontend compatibility contract, and maps each file in the repository.

## 1. Runtime vs Offline Components

| Component | Status | Role | Key Path |
|---|---|---|---|
| **Flask Inference API** | Live (Render free tier, Gunicorn) | Serves public liveness/docs routes and HMAC-protected `POST /predict` | `app.py`, `Procfile` |
| **Swagger UI & OpenAPI Spec** | Live (zero-dependency) | Serves `static/openapi.yaml` (OpenAPI `3.0.3`) and pinned `swagger-ui-dist@5.36.0` HTML at `/apidocs` | `app.py`, `static/openapi.yaml` |
| **Production XGBoost (`v2`)** | Live (CPU, loaded at startup) | Classifies `21` scheme-invariant lexical features (`model_v2.pkl` + `metadata_v2.pkl`) | `models/model_v2.pkl`, `models/metadata_v2.pkl` |
| **Feature Extractor** | Shared (training + runtime) | Canonicalizes URLs (strips scheme, `www.`, trailing `/`) and computes `21` lexical/host/path features | `feature_extractor.py` |
| **Local HMAC Client** | Optional CLI | Stdlib-only client that signs `X-TIMESTAMP` and calls `/predict` (`timeout=90` for cold starts) | `scripts/demo_predict.py` |
| **Data Ingestion & Preprocessing** | Offline pipeline | Merges raw CSVs with strict label validation, deduplicates, and caps URLs at `10` per registered domain | `data_ingestion.py`, `data_preprocessing.py` |
| **Model Comparison & Tuning** | Offline pipeline | Benchmarks LogisticRegression, LinearSVC (calibrated), RandomForest, and XGBoost on `GroupShuffleSplit`; tunes RF/XGB via `GroupKFold` | `compare_models.py`, `hypertuning.py` |
| **Production Training Script** | Offline pipeline | Trains `model_v2.pkl` on zero-overlap domain split and writes evaluation metrics to `metadata_v2.pkl` | `train_model.py` |

## 2. Pipeline, Security Boundaries & Request Flows

1. **Offline ML Pipeline (`v2`):**
   - `data_ingestion.py` merges `data/raw/malicious_phish.csv` and `data/raw/phishing_site_urls.csv`, deduplicates URLs, and runs `normalize_label()` strictly: known unsafe values map to `1`, known safe values map to `0`, and `None`, `NaN`, empty, or unrecognized labels raise `ValueError` instead of falling back silently.
   - `data_preprocessing.py` applies `canonicalize_url()` (stripping `http://`, `https://`, leading `www.`, and trailing slashes), deduplicates again, extracts registered domains (handling two-part suffixes like `.co.uk` and IPv4 hosts), shuffles deterministically (`random_state=42`), and caps each domain at `10` rows (`333,399` rows across `184,624` domains from `707,514` unique URLs).
   - `feature_extractor.py` computes `21` scheme-invariant lexical features (`host`/`path`/`query` lengths, dot and dash counts, host digits, digit and letter ratios, IPv4 flag, `@` and `//` counts, subdomain count, directory depth, query parameter count, hostname Shannon entropy, URL shortener match, `16` suspicious keywords, and `17` suspicious TLDs).
   - `compare_models.py`, `hypertuning.py`, and `train_model.py` split exclusively by registered domain via `GroupShuffleSplit` (`266,753` train / `66,646` test, `0` domain overlap). See [Model Evaluation Report](reports/model_evaluation.md) for full `v1` vs `v2` results.
2. **Public vs Protected API Routes:**
   - **Public routes:** `GET /` (plain-text `"Phishing Detection Microservice is Active."`), `GET /health` (JSON with `service`, `status`, `model_loaded`), `GET /openapi.yaml` (`text/yaml` served via `send_from_directory` from `STATIC_DIR`), and `GET /apidocs` (minimal HTML loading pinned `swagger-ui-dist@5.36.0` from `unpkg.com` with zero added Python packages).
   - **Protected route (`POST /predict`):** Fails closed with HTTP `503` if neither `INTERNAL_SECRET` nor legacy fallback `MOHIT_SHARED_SECRET` is configured in the environment. No hardcoded secret fallback exists in `app.py`.
3. **HMAC-SHA256 & Replay Guard:**
   - Requires `X-TIMESTAMP` (finite Unix epoch string within `+/-60` seconds of server clock; missing returns `401`, non-numeric returns `400`, expired or non-finite returns `401`) and `X-INTERNAL-SECRET` (hex-encoded HMAC-SHA256 digest of the raw `X-TIMESTAMP` UTF-8 bytes keyed with the shared secret).
   - Compares signatures in constant time with `hmac.compare_digest` (`401` on mismatch).
   - Signs only `X-TIMESTAMP` (not the request body) to stay backward compatible with existing gateway callers.
   - `scripts/demo_predict.py` mirrors the exact secret fallback order, timestamp format, and HMAC calculation using Python standard-library modules only (plus optional `python-dotenv` import).
4. **SSRF-Safe Redirect Tracing:**
   - `check_redirects()` validates that schemes are strictly `http`/`https` and checks `_is_public_host()` via `ipaddress` and `socket.getaddrinfo`, rejecting `localhost`, private, loopback, link-local, reserved, multicast, and unspecified IPs before sending any outbound request.
   - Follows `HEAD` redirects only (`max_redirects=5`, `timeout=3` seconds), re-validates the final target host, and falls back to the raw URL on timeout, DNS failure, or `ValueError` without fetching HTML payloads.
5. **Render Free-Tier Runtime & Cold Start:**
   - `.python-version` pins Python `3.11` to match `.github/workflows/ci.yml` and pinned ML wheels (`numpy==1.26.4`, `pandas==2.2.2`, `scikit-learn==1.5.0`, `xgboost==2.0.3`, `joblib==1.4.2`).
   - `Procfile` runs `gunicorn app:app --bind 0.0.0.0:${PORT:-5001}`.
   - Allow **1–2 minutes** for the first request to cold-start after 15 minutes of inactivity; this service intentionally avoids 24/7 cron pinging.

## 3. Response Schema & v1 Frontend Compatibility Contract

`POST /predict` returns `url_analyzed`, `is_phishing`, `phishing_probability`, `security_report`, and `features_debug` (exact OpenAPI definition in [`static/openapi.yaml`](../static/openapi.yaml)):

- **`security_report`:** Contains `risk_level` (`SAFE`, `MODERATE`, `CRITICAL`), `action_taken` (`Allowed`, `Warning`, `Blocked`), `https_status` (`"Secure (HTTPS)"` when `final_url` starts with `https://`, `"Not Secure (HTTP)"` otherwise), and `advice` (string list).
- **`features_debug`:** Strictly API response metadata computed **after** model inference (scheme is never fed into XGBoost). Returns `url_length`, `dot_count`, `digit_count`, `special_chars`, `subdomains`, `entropy`, `suspicious_words`, `has_ip`, `has_suspicious_tld`, plus two HTTPS flags:
  - `uses_https` (`boolean`): Clean `v2` field (`true` for `https://`, `false` otherwise). Use this in new integrations.
  - `is_https` (`integer`, deprecated): Legacy `v1` inverted flag (`0` = HTTPS, `1` = HTTP) preserved unchanged so existing frontend consumers do not break.

## 4. Tech Stack & Repository Code Map

**Tech Stack:** Python `3.11`, Flask (`>=3.0.0`, tested on `3.1.3`), Gunicorn (`>=21.2.0`), XGBoost (`2.0.3`), scikit-learn (`1.5.0`), Pandas (`2.2.2`), NumPy (`1.26.4`), Joblib (`1.4.2`), Requests (`2.32.3`), Pytest (`>=8.0.0`).

- `app.py` — Flask API (`GET /`, `/health`, `/openapi.yaml`, `/apidocs`, `POST /predict`), fail-closed HMAC auth, replay guard, SSRF-safe `HEAD` redirect tracing, and response builder.
- `feature_extractor.py` — `canonicalize_url()`, `get_registered_domain()`, `calculate_entropy()`, and the `21`-element `FEATURE_NAMES` extractor.
- `data_ingestion.py` — Merges raw CSVs, deduplicates URLs, and strictly validates labels via `normalize_label()`.
- `data_preprocessing.py` — Canonicalizes URLs, deduplicates, and caps rows at `10` per registered domain.
- `train_model.py` — Trains production XGBoost `v2` on `GroupShuffleSplit` and writes `models/model_v2.pkl` and `models/metadata_v2.pkl`.
- `compare_models.py` — Runs the zero-leakage comparison across LogisticRegression, LinearSVC (calibrated), RandomForest, and XGBoost.
- `hypertuning.py` — Runs `GroupKFold` `RandomizedSearchCV` tuning for RandomForest and XGBoost.
- `config.py` — Central file paths, `MAX_URLS_PER_DOMAIN=10`, `TEST_SIZE=0.2`, and `RANDOM_STATE=42`.
- `scripts/demo_predict.py` — Stdlib-only HMAC-signed CLI client for testing `/predict` locally or on Render.
- `static/openapi.yaml` — OpenAPI `3.0.3` specification backing `GET /openapi.yaml` and `GET /apidocs`.
- `.python-version` — Pins Render Python runtime to `3.11` to match CI and pinned ML dependencies.
- `Procfile` — Production Gunicorn start command (`gunicorn app:app --bind 0.0.0.0:${PORT:-5001}`).
- `models/` — Serialized production artifacts (`model_v2.pkl`, `metadata_v2.pkl`).
- `tests/` — Offline pytest suite (`test_api.py`, `test_feature_extractor.py`, `test_pipeline.py`; `20` passing tests).
- `docs/reports/model_evaluation.md` — Before-vs-after `v1` to `v2` evaluation report and sample URL sanity checks.

## 5. Deployment Environment Variables (Render)

Required environment-variable **names** (never commit or paste secret values):
- `INTERNAL_SECRET` — Primary shared secret for HMAC-SHA256 verification on `POST /predict` (fail-closed `503` if unset).
- `MOHIT_SHARED_SECRET` — Legacy fallback secret env var checked only if `INTERNAL_SECRET` is unset or empty.
- `PORT` — HTTP bind port injected by Render (defaults to `5001` locally).
- `MODEL_PATH` — Optional override path for `load_active_model()` (defaults to `models/model_v2.pkl`).
