import os
from datetime import datetime, timezone
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

import config
from feature_extractor import FEATURE_NAMES, extract_features


def train_model(data_path=None, model_path=None, metadata_path=None):
    """Train production XGBoost classifier on a domain-grouped split and save artifacts."""
    data_path = data_path or config.PROCESSED_DATA_PATH
    model_path = model_path or config.ACTIVE_MODEL_PATH
    metadata_path = metadata_path or config.ACTIVE_METADATA_PATH

    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Processed dataset not found at {data_path}. Run data_preprocessing.py first.")

    df = pd.read_csv(data_path).dropna(subset=["url", "domain", "label"]).reset_index(drop=True)
    print(f"Loaded {len(df)} processed URLs across {df['domain'].nunique()} domains")

    X = np.array([extract_features(u) for u in df["url"]], dtype=np.float32)
    y = df["label"].astype(int).values
    groups = df["domain"].values

    splitter = GroupShuffleSplit(n_splits=1, test_size=config.TEST_SIZE, random_state=config.RANDOM_STATE)
    train_idx, test_idx = next(splitter.split(X, y, groups))
    domain_overlap = len(set(groups[train_idx]) & set(groups[test_idx]))
    if domain_overlap != 0:
        raise RuntimeError(f"Expected 0 domain overlap between splits, got {domain_overlap}")

    clf = XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.15,
        min_child_weight=5,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        n_jobs=-1,
        random_state=config.RANDOM_STATE,
    )
    clf.fit(X[train_idx], y[train_idx])

    y_pred = clf.predict(X[test_idx])
    y_prob = clf.predict_proba(X[test_idx])[:, 1]

    acc = float(accuracy_score(y[test_idx], y_pred))
    prec = float(precision_score(y[test_idx], y_pred))
    rec = float(recall_score(y[test_idx], y_pred))
    f1 = float(f1_score(y[test_idx], y_pred))
    roc_auc = float(roc_auc_score(y[test_idx], y_prob))
    pr_auc = float(average_precision_score(y[test_idx], y_prob))
    cm = confusion_matrix(y[test_idx], y_pred).tolist()
    importances = {
        name: round(float(score), 6)
        for name, score in sorted(zip(FEATURE_NAMES, clf.feature_importances_), key=lambda item: -item[1])
    }

    print("=" * 56)
    print("PRODUCTION MODEL EVALUATION (Zero Domain Leakage)")
    print(f"Train Rows: {len(train_idx)} | Test Rows: {len(test_idx)} | Overlap: {domain_overlap}")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print(f"ROC-AUC:   {roc_auc:.4f}")
    print(f"PR-AUC:    {pr_auc:.4f}")
    print(f"Confusion Matrix [[TN, FP], [FN, TP]]: {cm}")
    print("=" * 56)

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(clf, model_path)

    metadata = {
        "model_version": "v2",
        "algorithm": "XGBoost",
        "training_date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "split_method": "GroupShuffleSplit(registered_domain, test_size=0.2, random_state=42)",
        "dataset_rows": int(len(df)),
        "unique_domains": int(df["domain"].nunique()),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "domain_overlap": int(domain_overlap),
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "confusion_matrix": cm,
        "feature_names": FEATURE_NAMES,
        "feature_importances": importances,
        "params": clf.get_params(),
    }
    joblib.dump(metadata, metadata_path)
    print(f"Saved model to {model_path} and metadata to {metadata_path}")
    return clf, metadata


if __name__ == "__main__":
    train_model()
