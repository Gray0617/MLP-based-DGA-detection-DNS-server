"""
DNS 仪表盘后端 - Flask API 服务
提供前端页面 + 数据接口，不嵌入任何 HTML 代码
"""
import os
import socket
import threading
import time

from flask import Flask, jsonify, request, send_file
from dnslib import DNSRecord, QTYPE, RCODE, EDNS0

from dns_log import get_stats, get_recent, clear_log

# ── DNSSEC (constants always available; crypto needs pycryptodome)
from dnssec import ALGORITHM_NAMES
_dnssec_available = False
_DnssecContext = None
try:
    from dnssec import verify_response_simple, DnssecContext as _DnssecContext
    _dnssec_available = True
except Exception:
    pass

app = Flask(__name__)

HTML_FILE = os.path.join(os.path.dirname(__file__), "dashboard.html")
DNS_HOST  = "127.0.0.1"
DNS_PORT  = 5300

# ── Shared DNSSEC context (lazy init on first use) ──────────────
_dnssec_ctx: "_DnssecContext | None" = None
_dnssec_ctx_lock = threading.Lock()


def _get_dnssec_ctx():
    """Return a shared DnssecContext singleton for trust chain verification."""
    global _dnssec_ctx
    if _dnssec_ctx is not None:
        return _dnssec_ctx
    if _DnssecContext is None:
        return None
    with _dnssec_ctx_lock:
        if _dnssec_ctx is not None:
            return _dnssec_ctx

        def _query_upstream(qname: str, qtype_str: str) -> bytes | None:
            """Query the local DNS server for DNSKEY/DS records."""
            try:
                r = DNSRecord.question(qname, qtype_str)
                r.add_ar(EDNS0(flags="do", udp_len=4096))
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(4)
                    s.sendto(r.pack(), (DNS_HOST, DNS_PORT))
                    raw, _ = s.recvfrom(4096)
                return raw
            except Exception:
                return None

        _dnssec_ctx = _DnssecContext(query_upstream=_query_upstream)
        root_ok = _dnssec_ctx.load_root_ksk()
        if root_ok:
            print("[DASHBOARD] DNSSEC trust chain verification enabled (root KSK loaded)")
        else:
            print("[DASHBOARD] DNSSEC root KSK not available, trust chain disabled")
        return _dnssec_ctx


def _parse_rr(rr) -> dict:
    return {
        "name": str(rr.rname).rstrip("."),
        "ttl":  rr.ttl,
        "cls":  "IN",
        "type": QTYPE.get(rr.rtype, f"TYPE{rr.rtype}"),
        "data": str(rr.rdata),
    }


def _analyze_dnssec(response: DNSRecord, qname: str = "", query_func=None) -> dict:
    """Extract DNSSEC metadata from a DNS response and attempt verification.

    Uses the shared DnssecContext for trust chain verification when available.
    Falls back to verify_response_simple() + DNSKEY fetch if needed.
    """
    all_rrs = list(response.rr) + list(response.auth) + list(response.ar)

    rrsig_rrs   = [rr for rr in all_rrs if rr.rtype == QTYPE.RRSIG]
    dnskey_rrs  = [rr for rr in all_rrs if rr.rtype == QTYPE.DNSKEY]
    ds_rrs      = [rr for rr in all_rrs if rr.rtype == QTYPE.DS]
    nsec_rrs    = [rr for rr in all_rrs if rr.rtype == QTYPE.NSEC]
    nsec3_rrs   = [rr for rr in all_rrs if rr.rtype == 50]  # NSEC3

    # Collect algorithms used
    algorithms = set()
    signers = set()
    for rr in rrsig_rrs:
        alg = rr.rdata.algorithm
        algorithms.add(ALGORITHM_NAMES.get(alg, f"ALG{alg}"))
        signers.add(str(rr.rdata.name).rstrip("."))

    result = {
        "enabled": True,
        "has_dnssec_records": bool(rrsig_rrs or dnskey_rrs or ds_rrs or nsec_rrs),
        "records": {
            "rrsig":  len(rrsig_rrs),
            "dnskey": len(dnskey_rrs),
            "ds":     len(ds_rrs),
            "nsec":   len(nsec_rrs),
            "nsec3":  len(nsec3_rrs),
        },
        "algorithms": sorted(algorithms),
        "signers":    sorted(signers),
        "chain":      [],   # trust chain zones (bottom-up, e.g. ['cloudflare.com', 'com', '.'])
    }

    # Attempt verification via dnssec module
    if _dnssec_available and rrsig_rrs:
        try:
            # ── Try full trust chain verification first ──────────
            ctx = _get_dnssec_ctx()
            if ctx is not None:
                vr = ctx.verify_response(response, qname)
                if vr.chain:
                    result["chain"] = [z.rstrip(".") if z != "." else "." for z in vr.chain]
                if vr.verified:
                    result["verification"] = {
                        "status": "PASS",
                        "label": "签名验证通过",
                        "verified_sigs": vr.sig_count,
                        "total_sigs": len(rrsig_rrs),
                        "detail": f"共 {vr.sig_count} 个签名已验证，信任链追溯至根",
                    }
                    return result
                elif vr.bogus:
                    result["verification"] = {
                        "status": "BOGUS",
                        "label": "签名验证失败",
                        "verified_sigs": 0,
                        "total_sigs": len(rrsig_rrs),
                        "detail": vr.error or "签名或信任链验证未通过",
                    }
                    return result
                # INDETERMINATE: fall through to DNSKEY fallback

            # ── Fallback: verify_response_simple + DNSKEY fetch ──
            vr = verify_response_simple(response)
            if vr.verified:
                result["verification"] = {
                    "status": "PASS",
                    "label": "签名验证通过",
                    "verified_sigs": vr.sig_count,
                    "total_sigs": len(rrsig_rrs),
                    "detail": f"共 {vr.sig_count} 个签名已验证",
                }
            elif vr.bogus:
                result["verification"] = {
                    "status": "BOGUS",
                    "label": "签名验证失败",
                    "verified_sigs": 0,
                    "total_sigs": len(rrsig_rrs),
                    "detail": vr.error or "RRSIG 签名验证未通过",
                }
            else:
                # 回包里没有 DNSKEY，尝试单独查询签名域的 DNSKEY
                retried = False
                if query_func is not None and signers:
                    for signer in signers:
                        try:
                            raw = query_func(signer, "DNSKEY")
                            if raw is None:
                                continue
                            dnskey_resp = DNSRecord.parse(raw)
                            merged = DNSRecord.parse(response.pack())
                            merged.rr.extend([rr for rr in dnskey_resp.rr
                                              if rr.rtype == QTYPE.DNSKEY])
                            merged.auth.extend([rr for rr in dnskey_resp.auth
                                                if rr.rtype == QTYPE.DNSKEY])
                            vr2 = verify_response_simple(merged)
                            if vr2.verified:
                                result["records"]["dnskey"] = result["records"].get("dnskey", 0) + \
                                    sum(1 for rr in dnskey_resp.rr if rr.rtype == QTYPE.DNSKEY)
                                result["verification"] = {
                                    "status": "PASS",
                                    "label": "签名验证通过",
                                    "verified_sigs": vr2.sig_count,
                                    "total_sigs": len(rrsig_rrs),
                                    "detail": f"共 {vr2.sig_count} 个签名已验证",
                                }
                                retried = True
                            elif vr2.bogus:
                                result["verification"] = {
                                    "status": "BOGUS",
                                    "label": "签名验证失败",
                                    "verified_sigs": 0,
                                    "total_sigs": len(rrsig_rrs),
                                    "detail": vr2.error or "RRSIG 签名验证未通过",
                                }
                                retried = True
                            if retried:
                                break
                        except Exception:
                            continue

                if not retried:
                    result["verification"] = {
                        "status": "INDETERMINATE",
                        "label": "无法确定",
                        "verified_sigs": 0,
                        "total_sigs": len(rrsig_rrs),
                        "detail": vr.error or "缺少 DNSKEY 记录或匹配的密钥",
                    }
        except Exception as e:
            result["verification"] = {
                "status": "ERROR",
                "label": "验证异常",
                "verified_sigs": 0,
                "total_sigs": len(rrsig_rrs),
                "detail": str(e),
            }
    elif not rrsig_rrs and (nsec_rrs or nsec3_rrs):
        result["verification"] = {
            "status": "NODATA",
            "label": "NSEC 否定应答",
            "verified_sigs": 0,
            "total_sigs": 0,
            "detail": "域名不存在，NSEC 记录证明",
        }
    elif not rrsig_rrs:
        result["verification"] = {
            "status": "INSECURE",
            "label": "未签名",
            "verified_sigs": 0,
            "total_sigs": 0,
            "detail": "该域未启用 DNSSEC",
        }

    return result


# ── page routes ──────────────────────────────────────────────────

@app.route("/")
def index():
    """返回独立的前端 HTML 页面，每次打开清空历史日志"""
    clear_log()
    if os.path.exists(HTML_FILE):
        return send_file(HTML_FILE)
    return "<h1>dashboard.html not found</h1>", 404


# ── data API ─────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    """返回统计数据：总查询 / 上游 / 缓存 / 拦截"""
    return jsonify(get_stats())


@app.route("/api/recent")
def api_recent():
    """返回最近 100 条查询日志"""
    return jsonify(get_recent(100))


@app.route("/api/dnssec_verify")
def api_dnssec_verify():
    """
    对指定域名做完整的 DNSSEC 验证（查询 A + DNSKEY + RRSIG）。
    GET /api/dnssec_verify?domain=cloudflare.com
    """
    domain = request.args.get("domain", "").strip()
    if not domain:
        return jsonify({"error": "domain is required"}), 400

    result = {"domain": domain, "steps": [], "records": {}, "verification": None}

    def _query(qname: str, qtype: str) -> DNSRecord | None:
        try:
            req = DNSRecord.question(qname, qtype)
            req.add_ar(EDNS0(flags="do", udp_len=4096))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(4)
                sock.sendto(req.pack(), (DNS_HOST, DNS_PORT))
                raw, _ = sock.recvfrom(4096)
            return DNSRecord.parse(raw)
        except Exception:
            return None

    # Step 1: Query A record with DNSSEC
    resp = _query(domain, "A")
    if resp is None:
        return jsonify({"error": "DNS query failed", **result}), 504

    all_rrs = list(resp.rr) + list(resp.auth) + list(resp.ar)
    rrsig_count = sum(1 for rr in all_rrs if rr.rtype == QTYPE.RRSIG)
    nsec_count  = sum(1 for rr in all_rrs if rr.rtype in (QTYPE.NSEC, 50))

    result["steps"].append({
        "step": 1,
        "action": f"查询 {domain} A 记录 (+dnssec)",
        "result": f"返回 {len(resp.rr)} 条记录, {rrsig_count} 个 RRSIG",
    })

    for rr_type, label in [(QTYPE.RRSIG, "rrsig"), (QTYPE.DNSKEY, "dnskey"),
                             (QTYPE.DS, "ds"), (QTYPE.NSEC, "nsec"), (50, "nsec3")]:
        count = sum(1 for rr in all_rrs if rr.rtype == rr_type)
        if count:
            result["records"][label] = count

    if not rrsig_count:
        result["verification"] = {"status": "INSECURE", "label": "未签名",
                                   "detail": "该域名未启用 DNSSEC，无 RRSIG 记录"}
        if nsec_count:
            result["verification"] = {"status": "NODATA", "label": "NSEC 证明",
                                       "detail": "NSEC 记录证明该记录类型不存在"}
        result["steps"].append({
            "step": 2, "action": "检查 RRSIG",
            "result": "未发现签名，域未启用 DNSSEC (INSECURE)"
        })
        return jsonify(result)

    # Step 2: Attempt verification via dnssec module
    if _dnssec_available:
        try:
            vr = verify_response_simple(resp)
            if vr.verified:
                result["verification"] = {"status": "PASS", "label": "验证通过",
                    "detail": f"共 {vr.sig_count} 个 RRSIG 签名有效"}
                result["steps"].append({
                    "step": 2, "action": "验证 RRSIG → DNSKEY",
                    "result": f"PASS — {vr.sig_count} 个签名通过加密验证"
                })
            elif vr.bogus:
                result["verification"] = {"status": "BOGUS", "label": "签名无效",
                    "detail": vr.error or "签名验证失败"}
                result["steps"].append({
                    "step": 2, "action": "验证 RRSIG → DNSKEY",
                    "result": "BOGUS — " + (vr.error or "签名不匹配")
                })
            else:
                # Try fetching DNSKEY separately
                dnskey_resp = _query(domain, "DNSKEY")
                if dnskey_resp:
                    dnskey_count = sum(1 for rr in dnskey_resp.rr if rr.rtype == QTYPE.DNSKEY)
                    result["records"]["dnskey"] = dnskey_count
                    result["steps"].append({
                        "step": 2,
                        "action": f"获取 {domain} DNSKEY",
                        "result": f"返回 {dnskey_count} 个 DNSKEY 记录",
                    })
                result["verification"] = {"status": "INDETERMINATE", "label": "无法确定",
                    "detail": vr.error or "缺少匹配的 DNSKEY"}
                result["steps"].append({
                    "step": 3, "action": "匹配 DNSKEY → RRSIG",
                    "result": "INDETERMINATE — " + (vr.error or "无匹配密钥")
                })
        except Exception as e:
            result["verification"] = {"status": "ERROR", "label": "验证异常", "detail": str(e)}
    else:
        result["verification"] = {"status": "UNAVAILABLE", "label": "模块未加载",
                                   "detail": "dnssec 模块不可用，请安装 pycryptodome"}

    return jsonify(result)


@app.route("/api/query")
def api_query():
    """
    向本地 DNS 服务器发起查询并返回解析结果。
    前端用这个接口来模拟 dig 命令。
    GET /api/query?domain=cloudflare.com&type=A&dnssec=true
    """
    domain = request.args.get("domain", "").strip()
    qtype  = request.args.get("type", "A").upper()
    dnssec = request.args.get("dnssec", "false").lower() in ("true", "1", "yes")
    server = request.args.get("server", "").strip()

    if not domain:
        return jsonify({"error": "domain is required"}), 400

    host, port = DNS_HOST, DNS_PORT
    if server:
        if ":" in server:
            h, p = server.rsplit(":", 1)
            host, port = h, int(p)
        else:
            host = server
            port = 53

    try:
        req = DNSRecord.question(domain, qtype)
        if dnssec:
            req.add_ar(EDNS0(flags="do", udp_len=4096))
        data = req.pack()

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            t0 = time.perf_counter()
            sock.sendto(data, (host, port))
            resp_data, _ = sock.recvfrom(4096)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

        resp = DNSRecord.parse(resp_data)

        a_records = [rr for rr in resp.rr if QTYPE.get(rr.rtype) == "A"]
        blocked   = bool(a_records) and all(str(rr.rdata) == "0.0.0.0" for rr in a_records)

        result = {
            "server":       f"{host}:{port}",
            "status":       RCODE.get(resp.header.rcode, str(resp.header.rcode)),
            "elapsed_ms":   elapsed_ms,
            "answer_count": len(resp.rr),
            "blocked":      blocked,
            "answer":       [_parse_rr(rr) for rr in resp.rr],
            "authority":    [_parse_rr(rr) for rr in resp.auth],
            "additional":   [_parse_rr(rr) for rr in resp.ar],
        }

        # ── DNSSEC analysis ──────────────────────────────────────
        if dnssec:
            def _query_dnskey(qname: str, qtype_str: str):
                """Helper to query DNSKEY/DS for DNSSEC verification."""
                try:
                    r = DNSRecord.question(qname, qtype_str)
                    r.add_ar(EDNS0(flags="do", udp_len=4096))
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(4)
                        s.sendto(r.pack(), (host, port))
                        raw, _ = s.recvfrom(4096)
                    return raw
                except Exception:
                    return None
            result["dnssec"] = _analyze_dnssec(resp, qname=domain, query_func=_query_dnskey)

        return jsonify(result)

    except socket.timeout:
        return jsonify({"error": "DNS server did not respond (timeout)"}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    try:
        app.run(host="0.0.0.0", port=5500, debug=False)
    except KeyboardInterrupt:
        print("\n[DASHBOARD] Shutting down...")
