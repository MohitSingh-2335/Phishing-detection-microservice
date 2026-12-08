import os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, GroupShuffleSplit, RandomizedSearchCV
from sklearn.metrics import f1_score, precision_score, recall_score
from xgboost import XGBClassifier

import config
from feature_extractor import extract_features


def tune_models(data_path=None, sample_size=50000):
    """Run domain-grouped RandomizedSearchCV for RandomForest and XGBoost."""
    data_path = data_path or config.PROCESSED_DATA_PATH
    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Processed dataset not found at {data_path}. Run data_preprocessing.py first.")

    df = pd.read_csv(data_path).dropna(subset=["url", "domain", "label"])
    if len(df) > sample_size:
        print(f"Sampling {sample_size} of {len(df)} rows for tuning...")
        df = df.sample(n=sample_size, random_state=config.RANDOM_STATE).reset_index(drop=True)

    print(f"Extracting features from {len(df)} URLs...")
    X = np.array([extract_features(u) for u in df["url"]], dtype=np.float32)
    y = df["label"].astype(int).values
    groups = df["domain"].values

    splitter = GroupShuffleSplit(n_splits=1, test_size=config.TEST_SIZE, random_state=config.RANDOM_STATE)
    train_idx, test_idx = next(splitter.split(X, y, groups))
    cv = GroupKFold(n_splits=3)

    rf_params = {
        "n_estimators": [100, 150, 200],
        "max_depth": [12, 16, 20, None],
        "min_samples_split": [2, 5, 10],
        "min_samples_leaf": [1, 2, 4],
    }
    xgb_params = {
        "n_estimators": [200, 300, 400],
        "learning_rate": [0.05, 0.1, 0.15, 0.2],
        "max_depth": [6, 8, 10],
        "subsample": [0.8, 1.0],
        "min_child_weight": [1, 3, 5],
        "colsample_bytree": [0.8, 1.0],
    }

    rf_search = RandomizedSearchCV(
        RandomForestClassifier(n_jobs=-1, random_state=config.RANDOM_STATE),
        param_distributions=rf_params,
        n_iter=8,
        scoring="f1",
        cv=cv,
        n_jobs=-1,
        random_state=config.RANDOM_STATE,
    )
    rf_search.fit(X[train_idx], y[train_idx], groups=groups[train_idx])
    rf_pred = rf_search.predict(X[test_idx])

    xgb_search = RandomizedSearchCV(
        XGBClassifier(eval_metric="logloss", n_jobs=-1, random_state=config.RANDOM_STATE),
        param_distributions=xgb_params,
        n_iter=8,
        scoring="f1",
        cv=cv,
        n_jobs=-1,
        random_state=config.RANDOM_STATE,
    )
    xgb_search.fit(X[train_idx], y[train_idx], groups=groups[train_idx])
    xgb_pred = xgb_search.predict(X[test_idx])

    print(
        f"RandomForest -> Prec={precision_score(y[test_idx], rf_pred):.4f}, "
        f"Rec={recall_score(y[test_idx], rf_pred):.4f}, F1={f1_score(y[test_idx], rf_pred):.4f}"
    )
    print("Best RF Params:", rf_search.best_params_)
    print(
        f"XGBoost      -> Prec={precision_score(y[test_idx], xgb_pred):.4f}, "
        f"Rec={recall_score(y[test_idx], xgb_pred):.4f}, F1={f1_score(y[test_idx], xgb_pred):.4f}"
    )
    print("Best XGB Params:", xgb_search.best_params_)
    return xgb_search.best_params_


if __name__ == "__main__":
    tune_models()
