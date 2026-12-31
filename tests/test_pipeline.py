import pandas as pd
import pytest

from data_ingestion import merge_datasets, normalize_label
from data_preprocessing import preprocess_data


def test_normalize_label_maps_safe_and_unsafe_values():
    assert normalize_label("phishing") == 1
    assert normalize_label("Defacement") == 1
    assert normalize_label("bad") == 1
    assert normalize_label("1") == 1
    assert normalize_label("benign") == 0
    assert normalize_label("good") == 0
    assert normalize_label("0") == 0


@pytest.mark.parametrize("bad_value", ["unknown", "bengin", "", "   ", None, float("nan")])
def test_normalize_label_rejects_unknown_and_missing_values(bad_value):
    with pytest.raises(ValueError, match="Unrecognized label value"):
        normalize_label(bad_value)


def test_merge_and_preprocess_caps_domains_and_deduplicates(tmp_path):
    csv1 = tmp_path / "src1.csv"
    csv2 = tmp_path / "src2.csv"
    master_out = tmp_path / "master.csv"
    proc_out = tmp_path / "processed.csv"

    pd.DataFrame({
        "url": [
            "https://www.google.com/1",
            "http://google.com/1",
            "https://google.com/2",
            "https://google.com/3",
            "https://google.com/4",
            "http://evil-login-check.xyz/a",
        ],
        "type": ["benign", "benign", "benign", "benign", "benign", "phishing"],
    }).to_csv(csv1, index=False)

    pd.DataFrame({
        "URL": [
            "https://www.google.com/1",
            "http://bad-bank-verify.top/login",
        ],
        "Label": ["good", "bad"],
    }).to_csv(csv2, index=False)

    merged = merge_datasets(csv_files=[str(csv1), str(csv2)], output_file=str(master_out))
    assert len(merged) == 7

    processed = preprocess_data(
        input_file=str(master_out),
        output_file=str(proc_out),
        max_per_domain=2,
        random_state=42,
    )
    assert (processed["domain"] == "google.com").sum() == 2
    assert set(processed.columns) == {"url", "domain", "label"}
