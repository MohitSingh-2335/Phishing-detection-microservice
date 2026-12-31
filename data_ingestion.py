import os
import pandas as pd

import config

UNSAFE_LABELS = {
    "bad", "phishing", "malicious", "malware", "defacement", "spam", "1", "1.0"
}
SAFE_LABELS = {"good", "benign", "safe", "legitimate", "0", "0.0"}


def normalize_label(value) -> int:
    """Convert raw dataset label strings or integers to binary (1=unsafe, 0=safe)."""
    if value is None or pd.isna(value):
        raise ValueError(f"Unrecognized label value: {value!r}")
    text = str(value).lower().strip()
    if text in UNSAFE_LABELS:
        return 1
    if text in SAFE_LABELS:
        return 0
    raise ValueError(f"Unrecognized label value: {value!r}")


def _find_column(columns, candidates):
    lower_map = {c.lower().strip(): c for c in columns}
    for name in candidates:
        if name in lower_map:
            return lower_map[name]
    return None


def merge_datasets(csv_files=None, output_file=None):
    """Load, normalize, deduplicate, and merge raw URL CSV files."""
    csv_files = csv_files or config.RAW_CSV_FILES
    output_file = output_file or config.MASTER_DATA_PATH
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    frames = []
    for path in csv_files:
        if not os.path.exists(path):
            print(f"Skipping missing dataset: {path}")
            continue

        print(f"Reading {path}...")
        df = pd.read_csv(path, low_memory=False, on_bad_lines="skip")
        url_col = _find_column(df.columns, ["url", "address", "website", "domain"])
        label_col = _find_column(df.columns, ["label", "type", "class", "status", "phishing"])

        if not url_col or not label_col:
            print(f"Skipping {path}: missing expected URL or label column")
            continue

        chunk = pd.DataFrame({
            "url": df[url_col].astype(str).str.strip(),
            "label": df[label_col].apply(normalize_label).astype(int),
        })
        chunk = chunk[chunk["url"] != ""]
        chunk = chunk[~chunk["url"].str.lower().isin(["nan", "none"])]
        frames.append(chunk)
        print(f"Loaded {len(chunk)} rows from {path}")

    if not frames:
        raise FileNotFoundError("No valid raw CSV datasets were found to merge.")

    master_df = pd.concat(frames, ignore_index=True)
    before_dedup = len(master_df)
    master_df = master_df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    removed = before_dedup - len(master_df)

    master_df.to_csv(output_file, index=False)
    print(f"Saved {len(master_df)} unique URLs ({removed} exact duplicates removed) to {output_file}")
    print("Class balance:", master_df["label"].value_counts().to_dict())
    return master_df


if __name__ == "__main__":
    merge_datasets()
