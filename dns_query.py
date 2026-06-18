from dnslib import DNSRecord, QTYPE

def show_dns_query(domain="www.example.com", qtype="A"):
    print(f"\n===== 生成并展示 DNS 查询：{domain}  {qtype} =====")

    # 创建查询（最简单方式）
    query = DNSRecord.question(domain, qtype)

    # 打印人类可读格式（最直观）
    print("=== 人类可读格式（类似 dig 的样子） ===")
    print(query)

    # 转成二进制（这就是 UDP 要发送的内容）
    packet = query.pack()
    print(f"\n报文总长度: {len(packet)} 字节")
    print("前 32 字节（hex）:", packet[:32].hex())

    # 拆解关键字段
    print("\n=== 字段拆解 ===")
    h = query.header
    print(f"  ID: {h.id:04x}  ({h.id})")
    print(f"  QR: {h.qr}  (0=query, 1=response)")
    print(f"  Opcode: {h.opcode}  (0=standard query)")
    print(f"  RD: {h.rd}  (Recursion Desired)")
    print(f"  QDCOUNT: {h.q}")

    q = query.questions[0]
    print(f"  QNAME: {q.qname}")
    print(f"  QTYPE: {q.qtype}  ({QTYPE.get(q.qtype, '未知')})")
    print(f"  QCLASS: {q.qclass}  (1=IN)")

# ---------------- 测试几种常见查询 ----------------
if __name__ == "__main__":
    show_dns_query("www.baidu.com", "A")
    show_dns_query("www.google.com", "AAAA")
    show_dns_query("qq.com", "MX")
