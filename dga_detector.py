"""
DGA 检测模块 - 加载训练好的模型，对外提供 is_malicious() 接口给服务器调用
"""

import os
import torch
from dga_features import extract_features
from model import DNSModel

MODEL_PATH = "dns_model.pth"

# 判定为恶意的概率阈值，高于这个值才拦截
# 调高阈值 → 误报少但漏报多；调低阈值 → 拦截多但可能误伤正常域名
THRESHOLD = 0.55

# 模块加载时就把模型读进来，避免每次查询都重新读文件
_model = None


def load_model(path: str = MODEL_PATH):
    global _model
    if not os.path.exists(path):
        print(f"[DGA] 找不到模型文件 {path}，请先运行 dga_train.py 训练模型")
        print("[DGA] 恶意域名检测功能已禁用")
        return
    try:
        _model = DNSModel(input_size=41, hidden_size1=512, hidden_size2=128, output_size=2)
        _model.load_state_dict(torch.load(path, map_location="cpu", weights_only=True))
        _model.eval()  # 一把切到 eval 模式，后面推理不用再调
        print(f"[DGA] 模型加载成功：{path}")
    except Exception as e:
        print(f"[DGA] 模型加载失败: {e}")
        _model = None


def is_malicious(domain: str) -> tuple[bool, float]:
    """
    判断一个域名是否为 DGA 恶意域名。
    返回 (是否恶意, 恶意概率)，模型未加载时直接返回 (False, 0.0) 放行。
    """
    if _model is None:
        return False, 0.0

    try:
        feature = extract_features(domain)
        feature = feature.unsqueeze(dim=0)
        with torch.no_grad():
            prob = _model(feature)[0][1].item()  # .item() 把 tensor 转成 Python float
        malicious = prob > THRESHOLD
        return malicious, prob
    except Exception as e:
        # 特征提取或推理失败就放行，不能因为检测模块出错把正常请求拦掉
        print(f"[DGA] 检测失败（{domain}）: {e}")
        return False, 0.0


if __name__ == "__main__":
    # 加载模型，测试几个典型域名
    load_model()

    if _model is None:
        print("模型未加载，无法测试")
    else:
        test_cases = [
            ("www.google.com",   "正常"),
            ("www.baidu.com",    "正常"),
            ("www.bilibili.com", "正常"),
            ("www.taobao.com",   "正常"),
            ("eqwzjxk.com",      "DGA"),
            ("xkqzjvtm.net",     "DGA"),
            ("b4dkq2zxp.com",    "DGA"),
            ("jsadf834nxz.org",  "DGA"),
        ]

        print(f"\n{'domain':<30} {'label':<10} {'predict':<10} {'prob':>8}")
        print("-" * 62)
        for domain, label in test_cases:
            malicious, prob = is_malicious(domain)
            prediction = "BLOCKED" if malicious else "ALLOW"
            correct = "OK" if (malicious == (label == "DGA")) else "WRONG"
            print(f"{domain:<30} {label:<10} {prediction:<10} {prob:>8.4f}  {correct}")
