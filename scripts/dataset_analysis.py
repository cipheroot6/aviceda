#!/usr/bin/env python3
"""Dataset statistical analysis and class distribution auditor."""

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent

datasets = {
    "IKE Anomaly": ROOT / "dataset" / "ike_anomaly" / "ike_train.csv",
    "ESP Traffic": ROOT / "dataset" / "esp_traffic" / "esp_train.csv",
    "Cipher Inference": ROOT / "dataset" / "cipher_inference" / "cipher_train.csv",
}

report = {}

for name, path in datasets.items():
    try:
        if not path.exists():
            report[name] = {"Error": f"File not found: {path}"}
            continue
        df = pd.read_csv(path)
        stats = {
            "Rows": len(df),
            "Columns": len(df.columns),
            "Missing Values": int(df.isnull().sum().sum()),
            "Duplicates": int(df.duplicated().sum()),
        }

        # Identify the target variable
        target_col = None
        for col in ["label", "class", "anomaly", "target", "traffic_class", "verdict", "cipher_suite", "traffic_type"]:
            if col in df.columns:
                target_col = col
                break

        if target_col:
            class_counts = df[target_col].value_counts().to_dict()
            stats["Class Balance"] = {str(k): int(v) for k, v in class_counts.items()}
            stats["Target Column"] = target_col

        # Basic bias check: are any numeric columns dominated by a single value (zero variance)?
        zero_var_cols = [col for col in df.columns if df[col].nunique() <= 1]
        stats["Zero Variance Columns"] = zero_var_cols

        report[name] = stats
    except Exception as e:
        report[name] = {"Error": str(e)}

output_path = ROOT / "dataset" / "dataset_analysis_report.json"
with open(output_path, "w") as f:
    json.dump(report, f, indent=4)
print(f"Analysis complete. Report saved to {output_path}")
