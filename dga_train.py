"""
DGA 模型训练脚本 — 三层 MLP（PyTorch）

数据来源:
  白名单: tranco.csv  (Tranco Top 域名)
  黑名单: dga.txt     (DGA 恶意域名)

输出:
  dns_model.pth       训练好的 PyTorch 模型权重

用法:
    python dga_train.py                # 从头训练
    python dga_train.py --epochs 50    # 指定训练轮数
"""

import os
import sys
import random
import pickle

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)

from dga_features import extract_features, FEATURE_NAMES
from model import DNSModel

# ── 配置 ──────────────────────────────────────────────────────────

WHITE_LIST_FILE = "tranco.csv"
BLACK_LIST_FILE = "dga.txt"
MODEL_OUTPUT = "dns_model.pth"

WHITE_SAMPLE_SIZE = 10000   # 白名单采样数
BLACK_SAMPLE_SIZE = 12000   # 黑名单采样数
BATCH_SIZE = 256
LEARNING_RATE = 0.001
epochs = 30
RANDOM_SEED = 42

# 模型超参数（与 model.py 保持一致）
INPUT_SIZE = 41
HIDDEN_SIZE1 = 512
HIDDEN_SIZE2 = 128
OUTPUT_SIZE = 2

random.seed(RANDOM_SEED)
torch.manual_seed(RANDOM_SEED)

# ── 数据加载 ──────────────────────────────────────────────────────

def load_white_list(path: str, n: int) -> list[str]:
    if not os.path.exists(path):
        print(f"[ERROR] 白名单文件未找到: {path}")
        sys.exit(1)
    domains = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split(",")
            domain = parts[1].strip() if len(parts) >= 2 else parts[0].strip()
            if domain:
                domains.append(domain)
            if len(domains) >= n * 3:
                break
    sampled = random.sample(domains, min(n, len(domains)))
    print(f"[DATA] 白名单: {len(sampled)} 条")
    return sampled


def load_black_list(path: str, n: int) -> list[str]:
    if not os.path.exists(path):
        print(f"[ERROR] 黑名单文件未找到: {path}")
        sys.exit(1)
    domains = []
    with open(path, encoding="latin-1") as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith("#"):
                domains.append(d)
    sampled = random.sample(domains, min(n, len(domains)))
    print(f"[DATA] 黑名单: {len(sampled)} 条")
    return sampled


# ── 训练 ──────────────────────────────────────────────────────────

def build_dataset(white: list[str], black: list[str]):
    """特征提取 + 标签 → TensorDataset"""
    print("[FEAT] 提取特征中...")
    X_list, y_list = [], []

    for domain in white:
        try:
            feat = extract_features(domain)
            X_list.append(feat)
            y_list.append(0)
        except Exception:
            pass

    for domain in black:
        try:
            feat = extract_features(domain)
            X_list.append(feat)
            y_list.append(1)
        except Exception:
            pass

    X = torch.stack(X_list)
    y = torch.tensor(y_list, dtype=torch.long)
    print(f"[FEAT] 完成: {len(X_list)} 条样本  (正常={y_list.count(0)}, 恶意={y_list.count(1)})")
    return X, y


def train(epochs: int = 30):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[INFO] 设备: {device}")

    # 加载数据
    white = load_white_list(WHITE_LIST_FILE, WHITE_SAMPLE_SIZE)
    black = load_black_list(BLACK_LIST_FILE, BLACK_SAMPLE_SIZE)
    X, y = build_dataset(white, black)

    # 划分训练/测试集
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_SEED, stratify=y
    )
    print(f"[SPLIT] 训练集={len(X_train)}  测试集={len(X_test)}")

    train_loader = DataLoader(
        TensorDataset(X_train, y_train),
        batch_size=BATCH_SIZE, shuffle=True
    )
    test_loader = DataLoader(
        TensorDataset(X_test, y_test),
        batch_size=BATCH_SIZE
    )

    # 构建模型
    model = DNSModel(INPUT_SIZE, HIDDEN_SIZE1, HIDDEN_SIZE2, OUTPUT_SIZE).to(device)
    criterion = nn.CrossEntropyLoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, mode="min", factor=0.5, patience=5
    )

    print(f"\n[TRAIN] 开始训练  epochs={epochs}  batch={BATCH_SIZE}  lr={LEARNING_RATE}")
    print(f"  {'Epoch':>5}  {'Train Loss':>11}  {'Test Acc':>9}  {'Test Prec':>9}  {'Test Rec':>9}  {'Test F1':>9}")
    print(f"  {'-'*5}  {'-'*11}  {'-'*9}  {'-'*9}  {'-'*9}  {'-'*9}")

    best_f1 = 0.0
    best_state = None

    for epoch in range(1, epochs + 1):
        # 训练阶段
        model.train()
        train_loss = 0.0
        for batch_X, batch_y in train_loader:
            batch_X, batch_y = batch_X.to(device), batch_y.to(device)
            optimizer.zero_grad()
            outputs = model(batch_X)
            loss = criterion(outputs, batch_y)
            loss.backward()
            optimizer.step()
            train_loss += loss.item() * batch_X.size(0)
        train_loss /= len(train_loader.dataset)

        # 评估阶段
        model.eval()
        all_preds, all_labels = [], []
        with torch.no_grad():
            for batch_X, batch_y in test_loader:
                batch_X = batch_X.to(device)
                outputs = model(batch_X)
                preds = outputs.argmax(dim=1).cpu()
                all_preds.extend(preds.tolist())
                all_labels.extend(batch_y.tolist())

        acc  = accuracy_score(all_labels, all_preds)
        prec = precision_score(all_labels, all_preds, zero_division=0)
        rec  = recall_score(all_labels, all_preds, zero_division=0)
        f1   = f1_score(all_labels, all_preds, zero_division=0)

        bar = chr(9608) * int(f1 * 40)
        print(f"  {epoch:>5}  {train_loss:>11.4f}  {acc:>9.4f}  {prec:>9.4f}  {rec:>9.4f}  {f1:>9.4f}  {bar}")

        scheduler.step(train_loss)

        if f1 > best_f1:
            best_f1 = f1
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

    # ── 最终评估 ─────────────────────────────────────────────────
    if best_state is not None:
        model.load_state_dict(best_state)

    model.eval()
    all_preds = []
    with torch.no_grad():
        for batch_X, _ in test_loader:
            batch_X = batch_X.to(device)
            outputs = model(batch_X)
            all_preds.extend(outputs.argmax(dim=1).cpu().tolist())

    print(f"\n[EVAL] 最佳 F1={best_f1:.4f}")
    print("[EVAL] 分类报告:")
    print(classification_report(all_labels, all_preds, target_names=["正常", "恶意"]))

    tn, fp, fn, tp = confusion_matrix(all_labels, all_preds).ravel()
    print("[EVAL] 混淆矩阵:")
    print(f"  正常→正常  (TN): {tn}")
    print(f"  正常→恶意  (FP): {fp}  ({fp/(fp+tn)*100:.2f}%)" if (fp+tn) > 0 else "  正常→恶意  (FP): 0")
    print(f"  恶意→正常  (FN): {fn}  ({fn/(fn+tp)*100:.2f}%)" if (fn+tp) > 0 else "  恶意→正常  (FN): 0")
    print(f"  恶意→恶意  (TP): {tp}")

    # ── 保存模型 ─────────────────────────────────────────────────
    torch.save(model.state_dict(), MODEL_OUTPUT)
    size_kb = os.path.getsize(MODEL_OUTPUT) / 1024
    print(f"\n[SAVE] {MODEL_OUTPUT}  ({size_kb:.1f} KB)")
    print("Done. 重启 dns_server.py 加载新模型。")
    return model


# ── 主入口 ───────────────────────────────────────────────────────

if __name__ == "__main__":
    n_epochs = 30
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == "--epochs" and i + 1 < len(args):
            n_epochs = int(args[i+1])

    print("=" * 50)
    print(f"  DGA 模型训练  [MLP / PyTorch]  epochs={n_epochs}")
    print("=" * 50)
    print()
    train(epochs=n_epochs)
