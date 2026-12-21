"""
Data Preprocessing Pipeline for Network Intrusion Detection Datasets (e.g. CIC-IDS2017 / NSL-KDD).
"""
import glob
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
import joblib
import os

CICIDS2017_COLUMN_MAP = {
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_len_fwd_packets",
    "Total Length of Bwd Packets": "total_len_bwd_packets",
    "Fwd Packet Length Max": "fwd_packet_length_max",
    "Fwd Packet Length Min": "fwd_packet_length_min",
    "Fwd Packet Length Mean": "fwd_packet_length_mean",
    "Flow Bytes/s": "flow_bytes_per_s",
    "Flow Packets/s": "flow_packets_per_s",
    "Packet Length Mean": "packet_length_mean",
    "Packet Length Std": "packet_length_std",
    "FIN Flag Count": "fin_flag_count",
    "SYN Flag Count": "syn_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "URG Flag Count": "urg_flag_count",
    "Down/Up Ratio": "down_up_ratio",
    "Average Packet Size": "average_packet_size",
    "Label": "label",
}

FEATURE_COLUMNS = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_len_fwd_packets",
    "total_len_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "packet_length_mean",
    "packet_length_std",
    "fin_flag_count",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "urg_flag_count",
    "down_up_ratio",
    "average_packet_size"
]

def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """Removes infinite values, handles missing values, and drops duplicates."""
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()
    df = df.drop_duplicates()
    return df

def preprocess_dataset(
    csv_path: str,
    target_column: str = "label",
    test_size: float = 0.2,
    random_state: int = 42,
    output_dir: str = "ml_engine/models"
):
    """
    Loads dataset, cleans, encodes target labels, scales features,
    and returns train/test splits while saving the scaler and encoder.
    """
    os.makedirs(output_dir, exist_ok=True)
    if os.path.isdir(csv_path):
        csv_files = sorted(glob.glob(os.path.join(csv_path, "**", "*.csv"), recursive=True))
        if not csv_files:
            raise FileNotFoundError(f"No CSV files found in {csv_path}")
        dfs = []
        for f in csv_files:
            chunk = pd.read_csv(f)
            chunk.columns = [c.strip() for c in chunk.columns]
            chunk = chunk.rename(columns=CICIDS2017_COLUMN_MAP)
            dfs.append(chunk[FEATURE_COLUMNS + [target_column]])
        df = pd.concat(dfs, ignore_index=True)
    else:
        df = pd.read_csv(csv_path)
        df.columns = [c.strip() for c in df.columns]
        df = df.rename(columns=CICIDS2017_COLUMN_MAP)

    df = clean_data(df)

    X = df[FEATURE_COLUMNS]
    y = df[target_column]

    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=test_size, random_state=random_state, stratify=y_encoded
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Save scaler and label encoder
    joblib.dump(scaler, os.path.join(output_dir, "scaler.joblib"))
    joblib.dump(label_encoder, os.path.join(output_dir, "label_encoder.joblib"))

    return X_train_scaled, X_test_scaled, y_train, y_test, label_encoder
