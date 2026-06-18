# DNS 智能拦截服务器 — 基于域名解析协议与机器学习

## 项目结构

```
lab_light/
│
├── dns_server.py        # DNS 代理服务器（UDP :5300）— 核心
├── dns_client.py        # 命令行查询工具（类 dig）
├── dns_query.py         # DNS 报文结构教学演示
├── dns_cache.py         # SQLite 缓存模块（TTL 感知 + 自动过期）
├── dns_log.py           # 查询日志模块（SQLite，供仪表盘统计）
├── dnssec.py            # DNSSEC 签名验证 + 信任链追溯（~660 行）
│
├── dashboard.html       # Web 仪表盘前端（终端绿 CRT 风格）
├── dashboard.py         # Flask API 后端（:5500，API + DNSSEC 分析）
├── run_dashboard.py     # 仪表盘启动包装器（确保模块正确加载）
├── start.py             # 一键启动器（server + dashboard + 打开浏览器）
│
├── model.py             # DNSModel：三层 MLP 网络定义（PyTorch）
├── dga_features.py      # 特征提取：域名 → 41 维向量（含域名归一化）
├── dga_train.py         # 模型训练脚本（PyTorch，支持 --epochs 参数）
├── dga_detector.py      # 在线检测接口：load_model() + is_malicious()
├── dns_model.pth        # 预训练 MLP 模型权重（~357 KB）
│
├── lb_config.json       # 负载均衡配置（域名 → 后端 IP 列表）
│
├── test_trust_chain.py  # DNSSEC 信任链独立测试脚本
├── dga.txt              # DGA 恶意域名黑名单
├── tranco.csv           # 正常域名白名单（Tranco）
└── dns_cache.db         # SQLite 数据库（缓存 + 日志，运行时生成）
```

## 快速开始

```bash
# 1. 安装依赖
pip install dnslib flask torch scikit-learn pycryptodome

# 2. 一键启动（DNS 服务器 + 仪表盘）
python start.py

# 3. 浏览器自动打开 http://127.0.0.1:5500
```

## 查询域名

```bash
# 通过本地服务器查询 A 记录
python dns_client.py www.baidu.com

# 指定记录类型
python dns_client.py @127.0.0.1:5300 qq.com MX

# 直接查询 Google DNS
python dns_client.py @8.8.8.8 example.com A

# 测试负载均衡（连续查 3 次看 IP 轮转）
python dns_client.py @127.0.0.1:5300 www.app.local A
python dns_client.py @127.0.0.1:5300 www.app.local A
python dns_client.py @127.0.0.1:5300 www.app.local A

# DNSSEC 验证 — 请求签名记录并验证
python dns_client.py @127.0.0.1:5300 cloudflare.com A +dnssec
python dns_client.py @8.8.8.8 ietf.org A +dnssec
```

## 请求处理流水线

```
客户端 DNS 查询
  │
  ├─ ① 缓存命中？     → DNSSEC 验证 → 直接返回
  ├─ ② DGA 恶意域名？ → 拦截，返回 0.0.0.0 (Sinkhole)
  ├─ ③ LB 负载均衡？  → 返回轮转后的多 A 记录
  └─ ④ 转发上游       → 8.8.8.8 → DNSSEC 验证 → 结果写入缓存
```

## DGA 检测

### 模型架构（三层 MLP）

```
Input(41) → FC(512) + ReLU + Dropout(0.3) + BatchNorm
         → FC(128) + ReLU + Dropout(0.3) + BatchNorm
         → FC(2) + Sigmoid → [正常概率, 恶意概率]
```

### 特征说明（41 维）

域名先经过 `strip_tld()` 归一化（`www.google.com` → `google`），再提取特征：

| 维度 | 特征 | 说明 |
|------|------|------|
| 1 | `length` | 核心域名长度 |
| 2-27 | `freq_a` ~ `freq_z` | 26 个字母的归一化频率 |
| 28-37 | `freq_0` ~ `freq_9` | 10 个数字的归一化频率 |
| 38 | `freq_hyphen` | 连字符频率 |
| 39 | `vowel_ratio` | 元音字母占比 |
| 40 | `max_consonant_seq` | 最长连续辅音数 |
| 41 | `entropy` | 香农熵（字符分布随机性） |

### 模型训练

```bash
# 从头训练（默认 30 epochs）
python dga_train.py

# 指定训练轮数
python dga_train.py --epochs 50
```

### 阈值调整

`dga_detector.py` 中修改 `THRESHOLD`（默认 0.55）：调高 → 减少误报，可能漏报；调低 → 拦截更多，可能误伤。

## 轮询负载均衡

编辑 `lb_config.json` 添加域名和对应的后端 IP 列表：

```json
{
  "www.app.local":     ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
  "api.service.local": ["172.16.0.101", "172.16.0.102"]
}
```

每次 A/AAAA 查询到达时，服务器按 Round-Robin 顺序轮转 IP 列表后直接返回。LB 结果不经过上游、不写入缓存。

## DNSSEC 签名验证与信任链

### 支持的算法

| 编号 | 算法                    | 状态        | 用途                         |
|------|-------------------------|-------------|------------------------------|
| 8    | RSA/SHA-256             | ✅ 已支持   | 根区 KSK、部分 TLD 签名      |
| 13   | ECDSA P-256/SHA-256     | ✅ 已支持   | cloudflare.com、com 等常用域 |

> 算法 5 (RSA/SHA-1)、7 (NSEC3)、10 (RSA/SHA-512)、14 (ECDSA P-384)、15/16 (EdDSA) 已定义常量但未实现验证。

### 两层验证设计

`dnssec.py` 提供两级验证，分别适用于不同场景：

| 函数 | 上游查询 | 信任链 | 适用场景 |
|------|----------|--------|----------|
| `verify_response_simple()` | 否 | 否 | 回包中自带 DNSKEY 时快速验证 |
| `DnssecContext.verify_response()` | 是 | **是** | 完整验证：RRSIG → DNSKEY → DS → 父域 → 根 KSK |

### 完整信任链验证流程

服务器和仪表盘各自维护独立的 `DnssecContext` 实例，均可执行完整的信任链追溯：

```text
上游回包 / 缓存命中 (含 RRSIG)
  │
  ├─ ① 按 (owner, type) 分组 RRSets，匹配 RRSIG → DNSKEY (key_tag)
  │      ├─ DNSKEY 不在本地？→ 向上游查询
  │      └─ 自签名验证：用 KSK 验证 DNSKEY RRset 的 RRSIG
  │
  ├─ ② 信任链向上追溯 (_verify_zone_trust)
  │      ├─ 向上游查询当前域的 DS 记录
  │      ├─ 验证 DS 摘要是否匹配 KSK (_verify_ksk_via_ds)
  │      ├─ 验证 DS RRset 的 RRSIG (由父域 DNSKEY 签名)
  │      └─ 递归到父域，重复 ① ~ ②
  │
  └─ ③ 到达根区 (.) — 与本地加载的 IANA Root KSK 比对
         ├─ key_tag 匹配 (20326 或 38696) + DNSKEY 位对位一致
         └─ 信任链完整
```

**信任链路径示例**：`cloudflare.com` → `com` → `.`（根域）

```text
cloudflare.com  ──DS验证──▶  com  ──DS验证──▶  . (根域)
                                    IANA Root KSK
                                    信任锚点 ✓
```

### 验证结果状态

| 状态 | 含义 |
|------|------|
| `PASS` | 签名有效，信任链可追溯至根（仪表盘显示绿色 ✓） |
| `BOGUS` | 签名验证失败或信任链断裂（红色 ✗） |
| `INDETERMINATE` | 缺少 DNSKEY 记录或匹配的密钥 |
| `INSECURE` | 该域未启用 DNSSEC，无 RRSIG 记录 |
| `NODATA` | 域名不存在，NSEC/NSEC3 否定应答证明 |

### 信任锚点

服务器启动时自动从上游（8.8.8.8）获取 IANA 根区 KSK：

- **key_tag=20326**（算法 8, RSA/SHA-256）— 当前活跃的根 KSK
- **key_tag=38696**（备用）— 也受支持
- 通过 `_dnssec_context.load_root_ksk()` 加载并验证

### 代码架构

`dnssec.py`（~660 行）：

- **工具层**：`compute_key_tag()` — 16 位密钥标签计算（RFC 4034 附录 B）
- **算法层**：`_verify_rsa_sha256()` / `_verify_ecdsa_p256()` — PyCryptodome 加密原语
- **协议层**：`verify_rrsig()` / `verify_ds()` — RFC 4034/4035 实现
- **辅助函数**：规范化 RR 排序（RFC 4034 §6.3）、签名数据构建、RDATA 序列化
- **服务层**：`DnssecContext` — 信任锚点管理 + DNSKEY/DS 缓存 + 递归信任链验证
  - `verify_response()` — 完整验证入口（含信任链追溯）
  - `_verify_zone_trust()` — 递归验证域信任（DNSKEY 自签名 → DS → 父域）
  - `_verify_ksk_via_ds()` — 通过 DS 验证 KSK 的可信性
  - `_get_parent_zone()` — 提取父域名称（com → root）

### 集成方式

**服务器端** (`dns_server.py`)：

- 上游回包和缓存命中时均触发 DNSSEC 验证
- 结果以 `[DNSSEC]` 前缀记录在控制台日志中
- `_dnssec_query_upstream()` 查询 DNSKEY/DS 并缓存至 SQLite
- 验证失败不影响正常转发——上游回复始终返回给客户端

**仪表盘** (`dashboard.py`)：

- 维护独立的 `DnssecContext` 单例（查询本地 DNS 服务器 127.0.0.1:5300）
- `/api/query` 接口返回 `dnssec` 字段，包含完整验证结果与信任链
- `/api/dnssec_verify` 接口提供分步骤的 DNSSEC 验证过程展示
- 前端 `_buildTrustChain()` 动态渲染信任链：叶子域 → TLD → 根 KSK

**客户端** (`dns_client.py`)：

- `+dnssec` 标志附加 EDNS0 DO 位，请求上游返回 RRSIG 记录

## 演示流程

```bash
# 1. 启动服务
python start.py

# 2. 正常域名 → 转发上游，返回真实 IP
python dns_client.py @127.0.0.1:5300 www.baidu.com A

# 3. DGA 恶意域名 → 被拦截，返回 0.0.0.0
python dns_client.py @127.0.0.1:5300 eqwzjxk.com A

# 4. 负载均衡域名 → 连续查询，观察 IP 轮转
python dns_client.py @127.0.0.1:5300 www.app.local A  # [10.0.0.1, 10.0.0.2, 10.0.0.3]
python dns_client.py @127.0.0.1:5300 www.app.local A  # [10.0.0.2, 10.0.0.3, 10.0.0.1]
python dns_client.py @127.0.0.1:5300 www.app.local A  # [10.0.0.3, 10.0.0.1, 10.0.0.2]

# 5. DNSSEC 签名验证 — 请求已签名域名
python dns_client.py @127.0.0.1:5300 cloudflare.com A +dnssec
# 服务器日志: [DNSSEC] cloudflare.com  验证通过 (共 1 个签名)

# 6. 打开 http://127.0.0.1:5500 查看仪表盘实时统计
#    在页面输入 cloudflare.com 并勾选 "DNSSEC" → 查看信任链可视化
#    信任链应显示: cloudflare.com → com → . (根域)  ✓ 信任锚点验证通过

# 7. 独立测试信任链
python test_trust_chain.py
```

## 技术栈

| 组件 | 技术 |
|------|------|
| DNS 协议解析 | dnslib |
| 机器学习 | PyTorch（三层 MLP，~150K 参数） |
| Web 后端 | Flask |
| Web 前端 | 纯 HTML/CSS/JS（终端 CRT 风格） |
| 数据存储 | SQLite（缓存 + 查询日志） |
| 负载均衡 | Round-Robin（JSON 配置，线程安全） |
| DNSSEC | RRSIG 签名验证 + 信任链（PyCryptodome） |
