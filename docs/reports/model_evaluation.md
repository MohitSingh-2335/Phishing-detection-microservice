# Model Evaluation Report: Fixing Scheme Shortcut and Domain Leakage (v1 to v2)

## Problem
The original production model (`v1`) reported `91.05%` accuracy (`91.37%` precision) on a random `80/20` split of `707,517` URLs, yet inverted real-world predictions: `https://www.google.com` scored `0.9914` (flagged as phishing), `https://github.com/MohitSingh-2335` scored `0.5002`, and `https://secure-paypal-login.xyz/account/verify` scored `0.4271` (passed as safe).

## Root Causes & Experimental Setup
1. **Protocol Shortcut (`80.13%` feature importance):** In the merged dataset, `91.7%` of safe URLs omitted `http/https` (defaulting to `https://` in feature extraction), while `46.2%` of unsafe URLs started with `http://`. XGBoost leaned heavily on `is_not_https` instead of URL structure.
2. **Domain Overlap Leakage (`81.34%`):** Under a random `80/20` split, `115,097` of `141,504` test URLs shared a registered domain with training URLs (`24,521` overlapping domains). Under a strict 5-fold `GroupKFold` by domain, `v1` accuracy dropped to `82.62%` (`0.7636` F1).
3. **Omitted Feature Bug:** `has_ip` was computed in `feature_extractor.py` but omitted from the returned 12-feature array.
4. **v2 Setup:** Merged `malicious_phish.csv` (`651,191` rows) and `phishing_site_urls.csv` (`549,346` rows) into `707,514` unique URLs, stripped schemes and leading `www.`, capped to `10` URLs per registered domain (`333,399` rows across `184,624` domains; `184,035` safe / `149,364` unsafe), extracted `21` scheme-invariant lexical features (fixing `has_ip` and separating host vs. path metrics), and evaluated with `GroupShuffleSplit` (`266,753` train / `66,646` test, `0` domain overlap).

## Results (Zero-Leakage Test Set: `66,646` URLs, `0` Domain Overlap)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | Fit Time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **XGBoost (v2 Production)** | **0.7537** | **0.7463** | **0.6767** | **0.7098** | **0.8369** | **0.8213** | 18.92 |
| RandomForest | 0.7468 | 0.7505 | 0.6461 | 0.6944 | 0.8293 | 0.8131 | 75.04 |
| LinearSVC (Calibrated) | 0.6441 | 0.7025 | 0.3478 | 0.4652 | 0.7026 | 0.6785 | 19.01 |
| LogisticRegression | 0.6439 | 0.7042 | 0.3451 | 0.4632 | 0.7028 | 0.6800 | 4.45 |

**v2 Confusion Matrix (`[[TN, FP], [FN, TP]]`):** `[[30152, 6824], [9593, 20077]]`

### Sanity Check (Before vs. After on Sample URLs)

| URL | v1 Probability (Old) | v2 Probability (New) | Expected |
|---|---:|---:|---|
| `https://www.google.com` | `0.9914` (Phishing) | `0.3710` (Safe) | Safe |
| `https://github.com/MohitSingh-2335` | `0.5002` (Phishing) | `0.2219` (Safe) | Safe |
| `https://secure-paypal-login.xyz/account/verify` | `0.4271` (Safe) | `0.9839` (Phishing) | Phishing |
| `http://secure-paypal-login.xyz/account/verify` | `0.9999` (Phishing) | `0.9839` (Phishing) | Phishing |
| `http://192.168.1.50/bank/update-wallet-account/signin.php` | `1.0000` (Phishing) | `0.9969` (Phishing) | Phishing |

## Verification & Known Limitations
- Verified via [`compare_models.py`](../../compare_models.py), [`train_model.py`](../../train_model.py), [`models/metadata_v2.pkl`](../../models/metadata_v2.pkl), and `pytest tests/ -v` (`13 passed` on `2026-12-08`).
- `v2` metrics (`75.37%` accuracy, `83.69%` ROC-AUC) are intentionally lower than `v1`'s leaky `91.05%` because zero domains overlap between train and test (`0` vs `81.34%`) and the HTTP/HTTPS shortcut was removed.
- Lexical-only detection does not inspect webpage DOM, TLS certificates, or domain reputation/allowlists, so legitimate URLs carrying sensitive keywords or long nested paths can still score above `0.50`.
