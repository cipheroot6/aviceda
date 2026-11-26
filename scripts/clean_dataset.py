#!/usr/bin/env python3
"""Dataset cleaning, zero-variance feature removal, and class balancing utility."""

from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

# 1. Process IKE Anomaly Dataset
print("Processing IKE Anomaly Dataset...")
ike_train_path = ROOT / "dataset" / "ike_anomaly" / "ike_train.csv"
ike_test_path = ROOT / "dataset" / "ike_anomaly" / "ike_test.csv"

if ike_train_path.exists() and ike_test_path.exists():
    df_ike_train = pd.read_csv(ike_train_path)
    df_ike_test = pd.read_csv(ike_test_path)

    # Drop zero variance columns: f_18 and f_24
    zero_var_cols_ike = ["f_18", "f_24"]
    df_ike_train = df_ike_train.drop(columns=zero_var_cols_ike, errors="ignore")
    df_ike_test = df_ike_test.drop(columns=zero_var_cols_ike, errors="ignore")

    # Oversample minority classes (1 and 2) to match majority class (0)
    target_count = df_ike_train["label"].value_counts().max()

    classes = df_ike_train["label"].unique()
    df_ike_train_balanced = pd.DataFrame()

    for c in classes:
        class_subset = df_ike_train[df_ike_train["label"] == c]
        if len(class_subset) < target_count:
            class_subset = class_subset.sample(target_count, replace=True, random_state=42)
        df_ike_train_balanced = pd.concat([df_ike_train_balanced, class_subset], axis=0)

    # Shuffle the balanced dataset
    df_ike_train_balanced = df_ike_train_balanced.sample(frac=1, random_state=42).reset_index(drop=True)

    # Save back to CSV
    df_ike_train_balanced.to_csv(ike_train_path, index=False)
    df_ike_test.to_csv(ike_test_path, index=False)
    print(f"IKE Anomaly Dataset balanced. New training shape: {df_ike_train_balanced.shape}")
else:
    print(f"Skipping IKE: {ike_train_path} not found.")

# 2. Process ESP Traffic Dataset
print("Processing ESP Traffic Dataset...")
esp_train_path = ROOT / "dataset" / "esp_traffic" / "esp_train.csv"
esp_test_path = ROOT / "dataset" / "esp_traffic" / "esp_test.csv"

if esp_train_path.exists() and esp_test_path.exists():
    df_esp_train = pd.read_csv(esp_train_path)
    df_esp_test = pd.read_csv(esp_test_path)

    # Drop zero variance columns: f_12 and f_15
    zero_var_cols_esp = ["f_12", "f_15"]
    df_esp_train = df_esp_train.drop(columns=zero_var_cols_esp, errors="ignore")
    df_esp_test = df_esp_test.drop(columns=zero_var_cols_esp, errors="ignore")

    # Save back to CSV
    df_esp_train.to_csv(esp_train_path, index=False)
    df_esp_test.to_csv(esp_test_path, index=False)
    print(f"ESP Traffic Dataset updated. New training shape: {df_esp_train.shape}")
else:
    print(f"Skipping ESP: {esp_train_path} not found.")

print("Dataset cleaning and balancing completed successfully.")
