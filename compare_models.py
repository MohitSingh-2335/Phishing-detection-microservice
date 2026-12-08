import os
import time
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from xgboost import XGBClassifier

import config
from feature_extractor import extract_features


def run_tournament(data_path=None):
    """Compare baseline classifiers on a zero-leakage domain-grouped holdout split."""
    data_path = data_path or config.PROCESSED_DATA_PATH
    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Processed dataset not found at {data_path}. Run data_preprocessing.py first.")

    df = pd.read_csv(data_path)
    df = df.dropna(subset=["url", "domain", "label"]).reset_index(drop=True)
    print(f"Extracting features from {len(df)} URLs across {df['domain'].nunique()} domains...")

    X = np.array([extract_features(u) for u in df["url"]], dtype=np.float32)
    y = df["label"].astype(int).values
    groups = df["domain"].values

    splitter = GroupShuffleSplit(n_splits=1, test_size=config.TEST_SIZE, random_state=config.RANDOM_STATE)
    train_idx, test_idx = next(splitter.split(X, y, groups))
    overlap = len(set(groups[train_idx]) & set(groups[test_idx]))
    print(f"Train={len(train_idx)} | Test={len(test_idx)} | Domain overlap={overlap}")

    models = {
        "LogisticRegression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=500, random_state=config.RANDOM_STATE),
        ),
        "LinearSVC": make_pipeline(
            StandardScaler(),
            CalibratedClassifierCV(
                LinearSVC(random_state=config.RANDOM_STATE, dual="auto"),
                cv=3,
            ),
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            min_samples_leaf=2,
            n_jobs=-1,
            random_state=config.RANDOM_STATE,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=300,
            max_depth=8,
            learning_rate=0.15,
            min_child_weight=5,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=config.RANDOM_STATE,
        ),
    }

    results = []
    for name, model in models.items():
        start = time.time()
        print(f"Training {name}...")
        model.fit(X[train_idx], y[train_idx])
        y_pred = model.predict(X[test_idx])
        y_prob = model.predict_proba(X[test_idx])[:, 1]
        elapsed = time.time() - start

        results.append({
            "Model": name,
            "Accuracy": round(accuracy_score(y[test_idx], y_pred), 4),
            "Precision": round(precision_score(y[test_idx], y_pred), 4),
            "Recall": round(recall_score(y[test_idx], y_pred), 4),
            "F1": round(f1_score(y[test_idx], y_pred), 4),
            "ROC_AUC": round(roc_auc_score(y[test_idx], y_prob), 4),
            "PR_AUC": round(average_precision_score(y[test_idx], y_prob), 4),
            "Fit_Sec": round(elapsed, 2),
        })

    results_df = pd.DataFrame(results).sort_values(by="F1", ascending=False).reset_index(drop=True)
    print("\n" + "=" * 72)
    print("ZERO-LEAKAGE MODEL COMPARISON (GroupShuffleSplit by Registered Domain)")
    print("=" * 72)
    print(results_df.to_string(index=False))
    return results_df


if __name__ == "__main__":
    run_tournament()
