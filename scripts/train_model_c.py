#!/usr/bin/env python3
import os
from pathlib import Path
os.chdir(Path(__file__).resolve().parent.parent)
import pandas as pd
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

def train_model_c():
    train_csv = "dataset/cipher_inference/cipher_train.csv"
    test_csv = "dataset/cipher_inference/cipher_test.csv"
    
    if not os.path.exists(train_csv):
        print(f"Skipping Model C: {train_csv} not found.")
        return

    print("--- Training Model C (Logistic Regression) ---")
    df_train = pd.read_csv(train_csv)
    df_test = pd.read_csv(test_csv)
    
    X_train = df_train.drop(columns=['label']).values.astype(np.float32)
    y_train = df_train['label'].values.astype(np.int64)
    
    X_test = df_test.drop(columns=['label']).values.astype(np.float32)
    y_test = df_test['label'].values.astype(np.int64)
    
    model = LogisticRegression(max_iter=1000)
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"Model C Accuracy: {acc * 100:.2f}%")
    
    # Export to ONNX
    initial_type = [('input', FloatTensorType([None, 10]))]
    
    onnx_model = convert_sklearn(model, initial_types=initial_type, target_opset=14, options={'zipmap': False})
    with open('backend/ml/model_c.onnx', "wb") as f:
        f.write(onnx_model.SerializeToString())
    print("Exported Model C to backend/ml/model_c.onnx\n")

if __name__ == "__main__":
    train_model_c()
