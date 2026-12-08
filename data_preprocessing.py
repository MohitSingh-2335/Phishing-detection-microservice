import os
import pandas as pd

import config
from feature_extractor import canonicalize_url, get_registered_domain


def preprocess_data(
    input_file=None,
    output_file=None,
    max_per_domain=None,
    random_state=None,
):
    """Canonicalize URLs, deduplicate, cap URLs per domain, and save training data."""
    input_file = input_file or config.MASTER_DATA_PATH
    output_file = output_file or config.PROCESSED_DATA_PATH
    max_per_domain = config.MAX_URLS_PER_DOMAIN if max_per_domain is None else max_per_domain
    random_state = config.RANDOM_STATE if random_state is None else random_state

    if not os.path.exists(input_file):
        raise FileNotFoundError(f"Master dataset not found at {input_file}. Run data_ingestion.py first.")

    df = pd.read_csv(input_file)
    print(f"Loaded {len(df)} rows from {input_file}")

    df = df.dropna(subset=["url"]).copy()
    df["url"] = df["url"].astype(str).map(canonicalize_url)
    df = df[df["url"] != ""]
    df["label"] = df["label"].astype(int)

    before_dedup = len(df)
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    print(f"Canonical deduplication removed {before_dedup - len(df)} rows; {len(df)} remain")

    df["domain"] = df["url"].map(get_registered_domain)
    df = df[df["domain"] != ""].copy()

    # Shuffle deterministically before domain capping so no domain order bias remains
    df = df.sample(frac=1, random_state=random_state).reset_index(drop=True)
    if max_per_domain and max_per_domain > 0:
        before_cap = len(df)
        df = df[df.groupby("domain").cumcount() < max_per_domain].reset_index(drop=True)
        print(f"Domain cap ({max_per_domain}/domain) kept {len(df)} of {before_cap} rows across {df['domain'].nunique()} domains")

    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    df[["url", "domain", "label"]].to_csv(output_file, index=False)
    print(f"Saved processed dataset to {output_file}")
    print("Class balance:", df["label"].value_counts().to_dict())
    return df


if __name__ == "__main__":
    preprocess_data()
