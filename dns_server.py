"""
DNS 服务器 - 监听本地 UDP 端口，把收到的查询转发给上游，再把结果返回给客户端
支持功能：缓存 / DGA 恶意域名拦截 / 轮询负载均衡
"""

import json
import os
import socket
import threading
from dnslib import DNSRecord, DNSError, QTYPE, RR, A, EDNS0
from dns_cache import init_db, cache_lookup, cache_store, clear_cache
from dga_detector import load_model, is_malicious
from dns_log import init_log_table, log_event
from dnssec import DnssecContext, VerifyResult

# 多线程同时往同一个 socket 里 sendto，Windows 下偶尔会出问题，加把锁保险
_send_lock = threading.Lock()

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 5300         # 53 需要管理员权限，测试阶段用 5300 就行
UPSTREAM_DNS = "8.8.8.8"  # 用谷歌的公共 DNS 做上游
UPSTREAM_PORT = 53
BUFFER_SIZE = 4096
LB_CONFIG_FILE = "lb_config.json"

# ── 轮询负载均衡 ──────────────────────────────────────────────────
# 线程安全：多线程并发查同一个域名时，轮转计数器要保证原子递增

_lb_lock = threading.Lock()
_lb_index: dict[str, int] = {}   # domain → 当前轮次
_lb_config: dict[str, list[str]] = {}

# ── DNSSEC 验证 ────────────────────────────────────────────────────
_dnssec_ctx: DnssecContext | None = None
_dnssec_lock = threading.Lock()


def _dnssec_query_upstream(qname: str, qtype_str: str) -> bytes | None:
    """Helper: build and send a DNSSEC-enabled query for DNSKEY/DS fetching.

    Also caches the response in SQLite so the dashboard's DNSSEC fallback query
    can hit the cache instead of forwarding upstream a second time.
    """
    from dnslib import EDNS0, QTYPE
    request = DNSRecord.question(qname, qtype_str)
    request.add_ar(EDNS0(flags="do", udp_len=4096))
    response_data = forward_to_upstream(request.pack())
    if response_data is not None:
        try:
            qtype_int = getattr(QTYPE, qtype_str, None)
            if qtype_int is not None:
                cache_store(qname.rstrip("."), qtype_int, response_data)
        except Exception:
            pass
    return response_data

def load_lb_config(path: str = LB_CONFIG_FILE):
    global _lb_config
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            _lb_config = json.load(f)
        total = sum(len(v) for v in _lb_config.values())
        print(f"[LB]  已加载 {len(_lb_config)} 条负载均衡规则，共 {total} 个后端 IP")
    else:
        print("[LB]  未找到 lb_config.json，负载均衡功能禁用")


def get_lb_ips(domain: str):
    """返回按轮询顺序排列的 IP 列表，未命中则返回 None"""
    ip_list = _lb_config.get(domain)
    if not ip_list:
        return None
    with _lb_lock:
        idx = _lb_index.get(domain, 0)
        rotated = ip_list[idx % len(ip_list):] + ip_list[:idx % len(ip_list)]
        _lb_index[domain] = idx + 1
    return rotated


def forward_to_upstream(data: bytes) -> bytes | None:
    # 新建一个临时 socket 把原始报文扔给 8.8.8.8，等它回包后直接返回
    # 用 with 语句确保 socket 用完自动关闭，不用手动 close
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(data, (UPSTREAM_DNS, UPSTREAM_PORT))
            response, _ = sock.recvfrom(BUFFER_SIZE)
            return response
    except socket.timeout:
        print("[WARN]  上游 DNS 查询超时")
        return None
    except Exception as e:
        print(f"[ERROR] 转发失败: {e}")
        return None


def handle_request(data: bytes, addr: tuple, server_sock: socket.socket):
    # 每个请求都在独立线程里跑这个函数
    # data: 客户端发来的原始 UDP 字节
    # addr: 客户端的 (ip, port)，回包时要用
    client_ip, client_port = addr

    def safe_send(payload: bytes):
        # sendto 套一层锁，顺便把发送失败的错误打出来，不然根本不知道包没发出去
        try:
            with _send_lock:
                server_sock.sendto(payload, addr)
        except Exception as e:
            print(f"[ERROR] 回包失败 → {client_ip}:{client_port}  {e}")

    try:
        # 用 dnslib 解析收到的二进制报文
        try:
            request = DNSRecord.parse(data)
        except DNSError as e:
            print(f"[ERROR] 报文解析失败（来自 {client_ip}）: {e}")
            return

        # 正常情况下 questions 只有一条，取第一条就够了
        if request.questions:
            q = request.questions[0]
            qname = str(q.qname).rstrip(".")  # dnslib 的域名末尾带点，去掉更好看
            qtype = q.qtype
            qtype_name = QTYPE.get(qtype, f"TYPE{qtype}")
            print(f"[QUERY] {client_ip}  {qname}  {qtype_name}")
        else:
            print(f"[QUERY] {client_ip}  （空查询，跳过）")
            return

        # 先查缓存，命中就直接返回，不用再问上游
        cached = cache_lookup(qname, qtype)
        if cached is not None:
            log_event(client_ip, qname, qtype_name, "cache")
            # ── DNSSEC 验证（缓存命中时也对缓存的响应做验证）
            if _dnssec_ctx is not None:
                try:
                    cached_r = DNSRecord.parse(cached)
                    has_rrsig = any(rr.rtype == QTYPE.RRSIG for rr in cached_r.rr)
                    has_rrsig = has_rrsig or any(rr.rtype == QTYPE.RRSIG for rr in cached_r.auth)
                    if has_rrsig:
                        result = _dnssec_ctx.verify_response(cached_r, qname)
                        status = "PASS" if result.verified else ("BOGUS" if result.bogus else "INDETERMINATE")
                        print(f"[DNSSEC] {qname}  cached, {status}  (共 {result.sig_count} 个签名)  {result.error or ''}")
                except Exception as e:
                    print(f"[DNSSEC] {qname}  cached, 验证异常: {e}")
            safe_send(cached)
            return

        # 检测是否为 DGA 恶意域名，是的话直接返回 0.0.0.0，不去问上游
        malicious, prob = is_malicious(qname)
        if malicious:
            print(f"[BLOCKED] {qname}  恶意概率 {prob:.2f}  → 返回 0.0.0.0")
            log_event(client_ip, qname, qtype_name, "blocked", prob)
            reply = request.reply()
            reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
            safe_send(reply.pack())
            return

        # 轮询负载均衡：匹配 lb_config.json 中的域名 → 返回轮转后的多 IP
        lb_ips = get_lb_ips(qname)
        if lb_ips and qtype_name in ("A", "AAAA"):
            print(f"[LB]    {qname}  → 轮询返回 {lb_ips[0]}（共 {len(lb_ips)} 个后端）")
            log_event(client_ip, qname, qtype_name, "lb", None)
            reply = request.reply()
            for ip in lb_ips:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(ip), ttl=10))
            safe_send(reply.pack())
            return

        # 缓存没命中，去问上游
        # 始终附加 DNSSEC DO 标志位，确保上游返回 RRSIG 记录
        # 这样缓存里的回包包含 DNSSEC 数据，后续 DNSSEC 查询不会错误地报告 INSECURE
        request.add_ar(EDNS0(flags="do", udp_len=4096))
        response_data = forward_to_upstream(request.pack())
        if response_data is None:
            # 上游没回，给客户端发个 SERVFAIL，总好过让客户端一直等到超时
            reply = request.reply()
            reply.header.rcode = 2  # rcode 2 = SERVFAIL
            print(f"[WARN]  {qname}  上游无响应，返回 SERVFAIL")
            safe_send(reply.pack())
            return

        # 打一下上游回包的内容，方便对照 Wireshark 抓包
        try:
            response = DNSRecord.parse(response_data)
            print(f"[REPLY] {qname}  → {len(response.rr)} 条记录  (rcode={response.header.rcode})")
            for rr in response.rr:
                print(f"        {rr.rname}  TTL={rr.ttl}  {rr.rdata}")
        except DNSError:
            pass  # 打印失败不影响转发，忽略就好

        # ── DNSSEC 验证（在上游回包后、缓存前做签名验证）
        dnssec_status = None
        if _dnssec_ctx is not None:
            try:
                has_rrsig = any(rr.rtype == QTYPE.RRSIG for rr in response.rr)
                has_rrsig = has_rrsig or any(rr.rtype == QTYPE.RRSIG for rr in response.auth)
                if has_rrsig:
                    result = _dnssec_ctx.verify_response(response, qname)
                    if result.verified:
                        status = "PASS"
                        print(f"[DNSSEC] {qname}  验证通过  (共 {result.sig_count} 个签名)")
                    elif result.bogus:
                        status = "BOGUS"
                        print(f"[DNSSEC] {qname}  验证失败 (BOGUS): {result.error}")
                    else:
                        status = "INDETERMINATE"
                        print(f"[DNSSEC] {qname}  验证不确定: {result.error}")
                    dnssec_status = status
                else:
                    print(f"[DNSSEC] {qname}  未签名 (INSECURE)")
                    dnssec_status = "INSECURE"
            except Exception as e:
                print(f"[DNSSEC] {qname}  验证异常: {e}")
                dnssec_status = "ERROR"

        # 把结果存进缓存，下次同样的查询直接从本地拿
        cache_store(qname, qtype, response_data)
        log_event(client_ip, qname, qtype_name, "upstream")

        # 把上游的原始回包直接转发给客户端，不做任何修改
        safe_send(response_data)

    except Exception as e:
        # 兜底，防止线程崩了却什么都没打出来，很难排查
        qname_str = qname if "qname" in locals() else "未知域名"
        print(f"[ERROR] 处理请求时崩了（{client_ip} 查 {qname_str}）: {e}")


def run_server():
    init_db()         # 启动时建好数据库和表，已存在则跳过
    clear_cache()     # 清空上次运行遗留的旧缓存，避免过期/无 RRSIG 的脏数据
    init_log_table()  # 建查询日志表，仪表盘要用
    load_model()      # 加载 DGA 检测模型，文件不存在时会打印提示但不会崩
    load_lb_config()  # 加载负载均衡配置

    # 初始化 DNSSEC 验证上下文
    global _dnssec_ctx
    _dnssec_ctx = DnssecContext(query_upstream=_dnssec_query_upstream)
    root_ok = _dnssec_ctx.load_root_ksk()
    if root_ok:
        print("[DNSSEC] 根信任锚点已加载，DNSSEC 签名验证已启用")
    else:
        print("[DNSSEC] 未能加载根信任锚点，验证将在无信任锚点模式下运行")

    print(f"[START] DNS 服务器启动  监听 {LISTEN_HOST}:{LISTEN_PORT}")
    print(f"[INFO]  上游 DNS → {UPSTREAM_DNS}:{UPSTREAM_PORT}")
    print("-" * 50)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_sock:
        # SO_REUSEADDR 的作用：程序重启时不用等旧端口释放，直接绑上去
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((LISTEN_HOST, LISTEN_PORT))

        while True:
            try:
                data, addr = server_sock.recvfrom(BUFFER_SIZE)
                # 每个请求开一个线程去处理，主循环继续接收下一个包，互不阻塞
                t = threading.Thread(
                    target=handle_request,
                    args=(data, addr, server_sock),
                    daemon=True  # 主程序退出时这些线程自动结束，不用手动清理
                )
                t.start()
            except KeyboardInterrupt:
                print("\n[STOP]  已关闭")
                break
            except Exception as e:
                print(f"[ERROR] 主循环出错: {e}")


if __name__ == "__main__":
    run_server()
