"""Local CLI demo for calling the HMAC-protected /predict endpoint."""

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

DEFAULT_API_URL = "https://phishing-detection-microservice.onrender.com/predict"
REQUEST_TIMEOUT_SECONDS = 90


def get_shared_secret() -> str:
    """Read shared HMAC secret using the same env fallback order as app.py."""
    return (
        os.getenv("INTERNAL_SECRET") or os.getenv("MOHIT_SHARED_SECRET") or ""
    ).strip()


def call_predict(api_url: str, target_url: str, secret: str) -> int:
    timestamp = str(int(time.time()))
    signature = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    payload = json.dumps({"url": target_url}).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-TIMESTAMP": timestamp,
            "X-INTERNAL-SECRET": signature,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_body)
                print(json.dumps(parsed, indent=2))
            except json.JSONDecodeError:
                print(raw_body)
            return 0
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        print(f"HTTP {exc.code}: {body}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Request failed: {exc.reason}", file=sys.stderr)
        return 1


def main() -> int:
    if len(sys.argv) < 2 or not sys.argv[1].strip():
        print('Usage: python scripts/demo_predict.py "https://example.com"', file=sys.stderr)
        return 1

    secret = get_shared_secret()
    if not secret:
        print(
            "Error: Set INTERNAL_SECRET (or MOHIT_SHARED_SECRET) in your environment or .env file.",
            file=sys.stderr,
        )
        return 1

    api_url = os.getenv("PHISHING_API_URL", DEFAULT_API_URL).strip() or DEFAULT_API_URL
    target_url = sys.argv[1].strip()
    return call_predict(api_url, target_url, secret)


if __name__ == "__main__":
    raise SystemExit(main())
