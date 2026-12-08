import os

RAW_DATA_DIR = os.path.join("data", "raw")
RAW_CSV_FILES = [
    os.path.join(RAW_DATA_DIR, "malicious_phish.csv"),
    os.path.join(RAW_DATA_DIR, "phishing_site_urls.csv"),
]

MASTER_DATA_PATH = os.path.join("data", "master_dataset.csv")
PROCESSED_DATA_PATH = os.path.join("data", "processed_dataset.csv")

MODELS_DIR = "models"
ACTIVE_MODEL_PATH = os.path.join(MODELS_DIR, "model_v2.pkl")
ACTIVE_METADATA_PATH = os.path.join(MODELS_DIR, "metadata_v2.pkl")

MAX_URLS_PER_DOMAIN = 10
TEST_SIZE = 0.2
RANDOM_STATE = 42

# Backward-compatible aliases
raw_data_path = RAW_DATA_DIR + os.sep
master_data_path = MASTER_DATA_PATH
processed_data_path = PROCESSED_DATA_PATH
active_model_path = ACTIVE_MODEL_PATH
active_metadata_path = ACTIVE_METADATA_PATH


def get_new_model_path():
    os.makedirs(MODELS_DIR, exist_ok=True)
    version = 1
    while True:
        model_name = os.path.join(MODELS_DIR, f"model_v{version}.pkl")
        metadata_name = os.path.join(MODELS_DIR, f"metadata_v{version}.pkl")
        if not os.path.exists(model_name) and not os.path.exists(metadata_name):
            return model_name, metadata_name
        version += 1
