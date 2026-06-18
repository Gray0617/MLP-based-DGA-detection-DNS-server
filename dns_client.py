"""
DNS 客户端 - 类似 dig 的命令行查询工具

用法：
    python dns_client.py www.baidu.com
    python dns_client.py www.baidu.com MX
    python dns_client.py @127.0.0.1:5300 www.baidu.com A
    python dns_client.py @8.8.8.8 qq.com MX
"""

import sys
import socket
import time
from dnslib import DNSRecord, QTYPE, RCODE, CLASS, EDNS0

# 没有指定服务器时用这个，默认指向本地服务器
DEFAULT_SERVER = "127.0.0.1"
DEFAULT_PORT   = 5300
TIMEOUT        = 5


def parse_args(argv: list[str]):
    """
    解析命令行参数，支持以下几种写法：
        www.baidu.com
        www.baidu.com A
        @127.0.0.1 www.baidu.com
        @127.0.0.1 www.baidu.com A
        @127.0.0.1:5300 www.baidu.com A
    返回 (server, port, domain, qtype)
    """
    server = DEFAULT_SERVER
    port   = DEFAULT_PORT
    domain = None
    qtype  = "A"
    dnssec = False

    args = argv[1:]  # 去掉脚本名

    # 检测 +dnssec 标志
    if "+dnssec" in args:
        dnssec = True
        args = [a for a in args if a != "+dnssec"]

    if not args:
        print("用法：python dns_client.py [@server[:port]] <domain> [type] [+dnssec]")
        print("示例：python dns_client.py @127.0.0.1:5300 www.baidu.com A +dnssec")
        sys.exit(1)

    # 第一个参数如果以 @ 开头，就是指定服务器
    if args[0].startswith("@"):
        addr = args[0][1:]  # 去掉 @
        if ":" in addr:
            server, port_str = addr.rsplit(":", 1)
            port = int(port_str)
        else:
            server = addr
            port = 53  # 非本地服务器默认用 53 端口
        args = args[1:]

    if not args:
        print("[错误] 没有指定要查询的域名")
        sys.exit(1)

    domain = args[0]

    if len(args) >= 2:
        qtype = args[1].upper()

    return server, port, domain, qtype, dnssec


def send_query(server: str, port: int, domain: str, qtype: str, dnssec: bool = False):
    # 构造查询报文，发出去，等回包
    try:
        request = DNSRecord.question(domain, qtype)
        if dnssec:
            request.add_ar(EDNS0(flags="do", udp_len=4096))
    except Exception as e:
        print(f"[错误] 查询类型 {qtype!r} 不合法：{e}")
        sys.exit(1)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT)
            start = time.perf_counter()
            sock.sendto(request.pack(), (server, port))
            response_data, _ = sock.recvfrom(4096)
            elapsed_ms = (time.perf_counter() - start) * 1000

        response = DNSRecord.parse(response_data)
        return response, elapsed_ms, request

    except socket.timeout:
        print(f"[超时] {server}:{port} 在 {TIMEOUT}s 内没有回包")
        sys.exit(1)
    except ConnectionResetError:
        # Windows 下 UDP 发到没人监听的端口会收到 ICMP 端口不可达，Python 抛这个异常
        print(f"[错误] {server}:{port} 没有服务在监听，确认服务器已启动")
        sys.exit(1)
    except OSError as e:
        print(f"[错误] 网络异常：{e}")
        sys.exit(1)


def print_result(response: DNSRecord, elapsed_ms: float, server: str, port: int,
                 domain: str, qtype: str, dnssec: bool = False):
    # 输出格式参考 dig，分三段：Header / 各 Section / 统计信息

    # ── Header ──────────────────────────────────────────────────────────────
    print()
    print(f"; <<>> dns_client.py <<>> @{server}:{port} {domain} {qtype}"
          f"{' +dnssec' if dnssec else ''}")
    print(f";; ->>HEADER<<- opcode: {response.header.opcode}, "
          f"status: {RCODE.get(response.header.rcode, response.header.rcode)}, "
          f"id: {response.header.id}")

    flags = []
    if response.header.qr:  flags.append("qr")
    if response.header.aa:  flags.append("aa")
    if response.header.tc:  flags.append("tc")
    if response.header.rd:  flags.append("rd")
    if response.header.ra:  flags.append("ra")
    print(f";; flags: {' '.join(flags)}; "
          f"QUERY: {response.header.q}, "
          f"ANSWER: {response.header.a}, "
          f"AUTHORITY: {response.header.auth}, "
          f"ADDITIONAL: {response.header.ar}")

    # ── Question ─────────────────────────────────────────────────────────────
    print()
    print(";; QUESTION SECTION:")
    for q in response.questions:
        qname  = str(q.qname)
        qtype_ = QTYPE.get(q.qtype, f"TYPE{q.qtype}")
        qcls   = CLASS.get(q.qclass, f"CLASS{q.qclass}")
        print(f";{qname:<40} {qcls:<6} {qtype_}")

    # ── Answer ────────────────────────────────────────────────────────────────
    if response.rr:
        print()
        print(";; ANSWER SECTION:")
        for rr in response.rr:
            _print_rr(rr)

        # 检测是否被服务器拦截：所有 A 记录都是 0.0.0.0 说明被 sinkhole 了
        a_records = [rr for rr in response.rr if QTYPE.get(rr.rtype) == "A"]
        if a_records and all(str(rr.rdata) == "0.0.0.0" for rr in a_records):
            print()
            print("  !! BLOCKED !! This domain was flagged as malicious (DGA)")
            print("  !! The server returned 0.0.0.0 (sinkhole) instead of the real IP")

    # ── Authority ─────────────────────────────────────────────────────────────
    if response.auth:
        print()
        print(";; AUTHORITY SECTION:")
        for rr in response.auth:
            _print_rr(rr)

    # ── Additional ────────────────────────────────────────────────────────────
    if response.ar:
        print()
        print(";; ADDITIONAL SECTION:")
        for rr in response.ar:
            _print_rr(rr)

    # ── DNSSEC 状态 ────────────────────────────────────────────────────────────
    if dnssec:
        print()
        print(";; DNSSEC STATUS:")
        all_rrs = list(response.rr) + list(response.auth) + list(response.ar)
        rrsig_count = sum(1 for rr in all_rrs if QTYPE.get(rr.rtype) == "RRSIG")
        dnskey_count = sum(1 for rr in all_rrs if QTYPE.get(rr.rtype) == "DNSKEY")
        ds_count = sum(1 for rr in all_rrs if QTYPE.get(rr.rtype) == "DS")
        if rrsig_count > 0:
            print(f";;   RRSIG records: {rrsig_count}")
        if dnskey_count > 0:
            print(f";;   DNSKEY records: {dnskey_count}")
        if ds_count > 0:
            print(f";;   DS records: {ds_count}")
        if rrsig_count == 0 and ds_count == 0:
            print(";;   (unsigned — no DNSSEC records in response)")

    # ── 统计 ──────────────────────────────────────────────────────────────────
    print()
    print(f";; Query time: {elapsed_ms:.0f} msec")
    print(f";; SERVER: {server}#{port}")
    print(f";; MSG SIZE rcvd: (varies)")
    print()


def _print_rr(rr):
    # 格式：域名  TTL  CLASS  TYPE  数据
    name  = str(rr.rname)
    ttl   = rr.ttl
    rtype = QTYPE.get(rr.rtype, f"TYPE{rr.rtype}")
    rcls  = CLASS.get(rr.rclass, f"CLASS{rr.rclass}")
    rdata = str(rr.rdata)
    print(f"{name:<45} {ttl:<8} {rcls:<6} {rtype:<8} {rdata}")


if __name__ == "__main__":
    server, port, domain, qtype, dnssec = parse_args(sys.argv)
    response, elapsed_ms, request = send_query(server, port, domain, qtype, dnssec)
    print_result(response, elapsed_ms, server, port, domain, qtype, dnssec)
