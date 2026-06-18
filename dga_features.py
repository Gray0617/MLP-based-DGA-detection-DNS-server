"""
DGA 特征提取 — 域名字符串 → 41 维数值向量，供 MLP 模型判断恶意域名

特征组成（共 41 维）：
  1. 域名长度
  2-27. 26 个字母的字符频率（a-z）
  28-37. 10 个数字的字符频率（0-9）
  38. 连字符 '-' 的频率
  39. 元音字母频率（aeiou）
  40. 最长连续辅音数
  41. 香农熵

输入域名会先经过 strip_tld() 归一化：
  www.google.com → google
  eqwzjxk.com    → eqwzjxk
"""

import math
from collections import Counter

import torch

# ── TLD / 子域名剥离 ─────────────────────────────────────────────

COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "io", "cn", "cc",
    "co", "uk", "de", "fr", "ru", "jp", "info", "biz",
}

COMMON_SUBDOMAINS = {"www", "mail", "ftp", "smtp", "pop", "imap", "mx", "ns", "cdn", "api"}

VOWELS = set("aeiou")
CONSONANTS = set("bcdfghjklmnpqrstvwxyz")


def strip_tld(domain: str) -> str:
    """去掉 TLD 和常见子域名前缀，只保留核心域名部分。

    www.google.com → google
    eqwzjxk.com    → eqwzjxk
    """
    parts = domain.lower().rstrip(".").split(".")
    while len(parts) > 1 and parts[-1] in COMMON_TLDS:
        parts.pop()
    while len(parts) > 1 and parts[0] in COMMON_SUBDOMAINS:
        parts.pop(0)
    return ".".join(parts)


# ── 特征提取 ─────────────────────────────────────────────────────

def extract_features(domain: str) -> torch.Tensor:
    """将域名转为 41 维特征向量（PyTorch Tensor）。

    调用方应确保传入的是未经 strip 的原始域名，
    函数内部会自动调用 strip_tld 归一化。
    """
    # 归一化：去 TLD、去 www 等前缀
    core = strip_tld(domain).replace(".", "")

    if not core:
        # 空字符串（极端情况）→ 返回零向量
        return torch.zeros(41, dtype=torch.float32)

    n = len(core)
    counter = Counter(core)

    features = []

    # 1. 长度
    features.append(n)

    # 2-27. 26 个字母的归一化频率
    for ch in 'abcdefghijklmnopqrstuvwxyz':
        features.append(counter[ch] / n)

    # 28-37. 10 个数字的归一化频率
    for ch in '0123456789':
        features.append(counter[ch] / n)

    # 38. 连字符频率
    features.append(counter['-'] / n)

    # 39. 元音频率
    features.append(sum(counter[ch] for ch in 'aeiou') / n)

    # 40. 最长连续辅音
    max_cons = 0
    cur_cons = 0
    for ch in core:
        if ch in CONSONANTS:
            cur_cons += 1
            max_cons = max(max_cons, cur_cons)
        else:
            cur_cons = 0
    features.append(max_cons)

    # 41. 香农熵
    ent = -sum((c / n) * math.log2(c / n) for c in counter.values())
    features.append(ent)

    return torch.tensor(features, dtype=torch.float32)


# 特征名列表（与 extract_features 输出顺序一一对应）
FEATURE_NAMES = [
    "length",
    *[f"freq_{ch}" for ch in "abcdefghijklmnopqrstuvwxyz"],
    *[f"freq_{ch}" for ch in "0123456789"],
    "freq_hyphen",
    "vowel_ratio",
    "max_consonant_seq",
    "entropy",
]

# 确保特征名数量与特征维度一致
assert len(FEATURE_NAMES) == 41, f"FEATURE_NAMES has {len(FEATURE_NAMES)} entries, expected 41"


# ── 自测 ─────────────────────────────────────────────────────────

if __name__ == "__main__":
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

    print(f"{'domain':<28} {'type':<8} {'core':<20} {'len':>4}  {'entropy':>8}  {'vowel':>6}  {'max_cons':>8}")
    print("-" * 95)
    for domain, label in test_cases:
        core = strip_tld(domain).replace(".", "")
        feat = extract_features(domain)
        print(f"{domain:<28} {label:<8} {core:<20} {feat[0]:>4.0f}  {feat[41]:>8.4f}  {feat[39]:>6.4f}  {feat[40]:>8.0f}")
