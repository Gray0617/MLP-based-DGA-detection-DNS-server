"""Quick test of DNSSEC trust chain verification."""
import sys
import socket
from dnslib import DNSRecord, QTYPE, EDNS0, RRSIG

from dnssec import DnssecContext, VerifyResult, verify_response_simple

UPSTREAM = "8.8.8.8"
BUFFER = 4096


def forward(raw: bytes) -> bytes | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(raw, (UPSTREAM, 53))
            return s.recvfrom(BUFFER)[0]
    except Exception as e:
        print(f"  [FETCH] Error: {e}")
        return None


def query_upstream(qname: str, qtype_str: str) -> bytes | None:
    print(f"  [FETCH] {qname} {qtype_str} ...", end=" ", flush=True)
    req = DNSRecord.question(qname, qtype_str)
    req.add_ar(EDNS0(flags="do", udp_len=4096))
    result = forward(req.pack())
    if result:
        r = DNSRecord.parse(result)
        rr_count = len([rr for rr in r.rr if rr.rtype != QTYPE.OPT])
        print(f"OK ({rr_count} records)")
    else:
        print("FAILED")
    return result


def main():
    print("=" * 60)
    print("DNSSEC Trust Chain Verification Test")
    print("=" * 60)
    print()

    # Init context with upstream query callback
    ctx = DnssecContext(query_upstream=query_upstream)

    # Load root trust anchor
    print("[1] Loading root KSK...")
    ok = ctx.load_root_ksk()
    print(f"     Root KSK loaded: {ok}")
    if not ok:
        print("     FAILED: cannot load root KSK")
        return 1
    print()

    # Query cloudflare.com A record
    print("[2] Querying cloudflare.com A ...")
    req = DNSRecord.question("cloudflare.com", "A")
    req.add_ar(EDNS0(flags="do", udp_len=4096))
    raw = forward(req.pack())
    if raw is None:
        print("     FAILED: no response")
        return 1
    response = DNSRecord.parse(raw)
    rrsig_count = sum(1 for rr in response.rr if rr.rtype == QTYPE.RRSIG)
    print(f"     Response: {len(response.rr)} answer RRs, {rrsig_count} RRSIGs")
    print()

    # Verify with trust chain
    print("[3] Running verify_response (with trust chain)...")
    print("-" * 40)
    result = ctx.verify_response(response, "cloudflare.com")
    print("-" * 40)
    print()
    print(f"     Result: verified={result.verified}, bogus={result.bogus}")
    print(f"     Sig count: {result.sig_count}")
    print(f"     Chain: {result.chain}")
    print(f"     Error: {result.error or '(none)'}")
    print()

    # Also test simple verification for comparison
    print("[4] Comparison: verify_response_simple (no upstream queries)...")
    vr2 = verify_response_simple(response)
    print(f"     Result: verified={vr2.verified}, bogus={vr2.bogus}")
    print(f"     Sig count: {vr2.sig_count}")
    print(f"     Error: {vr2.error or '(none)'}")
    print()

    # Summary
    if result.verified:
        print("=" * 60)
        print("SUCCESS: Trust chain verification passed!")
        print("=" * 60)
        return 0
    else:
        print("=" * 60)
        print(f"NOTE: verify_response returned verified={result.verified}")
        print("=" * 60)
        return 0


if __name__ == "__main__":
    sys.exit(main())
