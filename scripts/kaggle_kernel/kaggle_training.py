#!/usr/bin/env python3
"""
Kaggle Training Script for VPN Analyzer Models.
This script is designed to run on Kaggle or a dedicated ML GPU machine.
It trains Model A (PyTorch 1D CNN) and Model B (XGBoost) and exports them to ONNX.

Requirements (Kaggle usually has these pre-installed):
!pip install torch xgboost onnxmltools skl2onnx pandas scikit-learn numpy
"""

import os
import subprocess
import sys

# Install required pip packages in Kaggle environment before importing them
subprocess.check_call([sys.executable, "-m", "pip", "install", "onnxmltools", "skl2onnx", "xgboost", "torch", "onnxscript"])

import pandas as pd
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import Dataset, DataLoader
import xgboost as xgb
from sklearn.metrics import accuracy_score
import onnxmltools
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.linear_model import LogisticRegression
from skl2onnx import convert_sklearn

# Auto-discover CSV paths in Kaggle
def find_csv(filename):
    for root, dirs, files in os.walk('/kaggle/input/'):
        if filename in files:
            return os.path.join(root, filename)
    return f"dataset/ike_anomaly/{filename}" if "ike" in filename else f"dataset/esp_traffic/{filename}"

IKE_TRAIN_CSV = find_csv("ike_train.csv")
IKE_TEST_CSV = find_csv("ike_test.csv")
ESP_TRAIN_CSV = find_csv("esp_train.csv")
ESP_TEST_CSV = find_csv("esp_test.csv")
CIPHER_TRAIN_CSV = find_csv("cipher_train.csv")
CIPHER_TEST_CSV = find_csv("cipher_test.csv")

# ==========================================
# MODEL A: PyTorch 1D CNN (IKE Anomaly)
# ==========================================

class IKEDataset(Dataset):
    def __init__(self, csv_file):
        df = pd.read_csv(csv_file)
        self.X = torch.tensor(df.drop(columns=['label']).values, dtype=torch.float32)
        self.y = torch.tensor(df['label'].values, dtype=torch.long)
        
    def __len__(self):
        return len(self.y)
    
    def __getitem__(self, idx):
        # Add channel dimension for 1D CNN: (batch_size, channels, seq_len)
        return self.X[idx].unsqueeze(0), self.y[idx]

class IKEAnomalyCNN(nn.Module):
    def __init__(self, num_features=28, num_classes=3):
        super().__init__()
        # Input shape: (batch_size, 1, 28)
        self.conv1 = nn.Conv1d(in_channels=1, out_channels=16, kernel_size=3, padding=1)
        self.relu1 = nn.ReLU()
        self.pool1 = nn.MaxPool1d(kernel_size=2) # output len: 14
        
        self.conv2 = nn.Conv1d(in_channels=16, out_channels=32, kernel_size=3, padding=1)
        self.relu2 = nn.ReLU()
        self.pool2 = nn.MaxPool1d(kernel_size=2) # output len: 7
        
        self.flatten = nn.Flatten()
        self.fc1 = nn.Linear(32 * 7, 64)
        self.relu3 = nn.ReLU()
        self.dropout = nn.Dropout(0.2)
        self.fc2 = nn.Linear(64, num_classes)
        # We output probabilities because infer.py uses argmax on the output directly.
        self.softmax = nn.Softmax(dim=1)

    def forward(self, x):
        # x comes in as (batch, 28), we unsqueeze to (batch, 1, 28) inside the model
        # so the final ONNX input shape remains [batch, 28].
        x = x.unsqueeze(1) 
        x = self.pool1(self.relu1(self.conv1(x)))
        x = self.pool2(self.relu2(self.conv2(x)))
        x = self.flatten(x)
        x = self.dropout(self.relu3(self.fc1(x)))
        x = self.fc2(x)
        return self.softmax(x)

def train_model_a(train_csv=IKE_TRAIN_CSV, test_csv=IKE_TEST_CSV):
    if not os.path.exists(train_csv):
        print(f"Skipping Model A: {train_csv} not found. Did you upload the dataset?")
        return

    print("--- Training Model A (1D CNN) ---")
    train_dataset = IKEDataset(train_csv)
    test_dataset = IKEDataset(test_csv)
    
    train_loader = DataLoader(train_dataset, batch_size=32, shuffle=True)
    test_loader = DataLoader(test_dataset, batch_size=32, shuffle=False)
    
    model = IKEAnomalyCNN(num_features=28)
    criterion = nn.CrossEntropyLoss()
    optimizer = optim.Adam(model.parameters(), lr=0.001)
    
    epochs = 15
    for epoch in range(epochs):
        model.train()
        total_loss = 0
        for X_batch, y_batch in train_loader:
            X_batch = X_batch.squeeze(1) 
            optimizer.zero_grad()
            outputs = model(X_batch)
            loss = criterion(outputs, y_batch)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
            
        print(f"Epoch {epoch+1}/{epochs} - Loss: {total_loss/len(train_loader):.4f}")
        
    model.eval()
    correct = 0
    total = 0
    with torch.no_grad():
        for X_batch, y_batch in test_loader:
            X_batch = X_batch.squeeze(1)
            outputs = model(X_batch)
            _, predicted = torch.max(outputs.data, 1)
            total += y_batch.size(0)
            correct += (predicted == y_batch).sum().item()
            
    print(f"Model A Accuracy: {100 * correct / total:.2f}%")
    
    # Export to ONNX
    dummy_input = torch.randn(1, 28)
    torch.onnx.export(
        model, 
        dummy_input, 
        "model_a.onnx", 
        input_names=["input"], 
        output_names=["output"],
        dynamic_axes={"input": {0: "batch_size"}, "output": {0: "batch_size"}},
        opset_version=14
    )
    print("Exported Model A to model_a.onnx\n")

# ==========================================
# MODEL B: XGBoost (ESP Traffic)
# ==========================================

def train_model_b(train_csv=ESP_TRAIN_CSV, test_csv=ESP_TEST_CSV):
    if not os.path.exists(train_csv):
        print(f"Skipping Model B: {train_csv} not found. Did you upload the dataset?")
        return

    print("--- Training Model B (XGBoost) ---")
    df_train = pd.read_csv(train_csv)
    df_test = pd.read_csv(test_csv)
    
    X_train = df_train.drop(columns=['label']).values.astype(np.float32)
    y_train_str = df_train['label'].values
    
    X_test = df_test.drop(columns=['label']).values.astype(np.float32)
    y_test_str = df_test['label'].values
    
    # Labels are already generated as integers (0 to 5) in esp_train.csv
    y_train = y_train_str.astype(np.int64)
    y_test = y_test_str.astype(np.int64)
    
    model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        objective='multi:softprob',
        num_class=6,
        eval_metric='mlogloss'
    )
    
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"Model B Accuracy: {acc * 100:.2f}%")
    
    # Export to ONNX
    initial_type = [('input', FloatTensorType([None, 16]))]
    
    # Zipmap=False prevents the output from being a dictionary of probabilities,
    # ensuring output[1] is a standard float tensor array matching PyTorch behavior.
    onnx_model = onnxmltools.convert_xgboost(
        model, 
        initial_types=initial_type, 
        target_opset=14
    )
    onnxmltools.utils.save_model(onnx_model, 'model_b.onnx')
    print("Exported Model B to model_b.onnx\n")

# ==========================================
# MODEL C: Logistic Regression (Cipher Mode)
# ==========================================

def train_model_c(train_csv=CIPHER_TRAIN_CSV, test_csv=CIPHER_TEST_CSV):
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
    
    model = LogisticRegression(max_iter=1000, multi_class='multinomial')
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"Model C Accuracy: {acc * 100:.2f}%")
    
    # Export to ONNX
    initial_type = [('input', FloatTensorType([None, 10]))]
    
    onnx_model = convert_sklearn(model, initial_types=initial_type, target_opset=14, options={'zipmap': False})
    with open('model_c.onnx', "wb") as f:
        f.write(onnx_model.SerializeToString())
    print("Exported Model C to model_c.onnx\n")

if __name__ == "__main__":
    train_model_a()
    train_model_b()
    train_model_c()
