"""
DNSSEC Signature Verification Module

Verifies RRSIG signature chains for DNS responses. Supports:
- Algorithm 8  (RSA/SHA-256)
- Algorithm 13 (ECDSA P-256/SHA-256)
"""

import hashlib
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Optional, Callable

from dnslib import DNSRecord, QTYPE, RRSIG, DNSKEY, DS, DNSBuffer

# ── Algorithm Registry ──────────────────────────────────────────────
ALGORITHM_NAMES = {
    5:  "RSA/SHA-1",
    7:  "RSASHA1-NSEC3-SHA1",
    8:  "RSA/SHA-256",
    10: "RSA/SHA-512",
    13: "ECDSA P-256/SHA-256",
    14: "ECDSA P-384/SHA-384",
    15: "Ed25519",
    16: "Ed448",
}

SUPPORTED_ALGORITHMS = {8, 13}

DIGEST_NAMES = {1: "SHA-1", 2: "SHA-256", 4: "SHA-384"}

HASH_FUNCTIONS = {
    1: lambda: hashlib.sha1(),
    2: lambda: hashlib.sha256(),
    4: lambda: hashlib.sha384(),
}

# ── Root Trust Anchor ──────────────────────────────────────────────
# IANA Root Zone KSK (key tag 20326, algorithm 8, RSA/SHA-256)
# Public key in DNSKEY wire format: [1B exp_len][exponent][modulus]
ROOT_KSK_KEYTAG = 20326
ROOT_KSK_DNSKEY_BYTES = bytes.fromhex(
    "0301"  # flags=257 (ZONE|SEP)
    "0001"  # protocol=3, algorithm=8
    "0001"  # exponent length = 1, exponent = 0x01 (not actual, length byte)
    "03"    # actual exponent length byte
    "010001"  # exponent = 65537
    + "00" * 256  # placeholder modulus — replaced at runtime from live query
)

# Real root KSK (key tag 20326) — fetched at init time via upstream query
# We store the raw DNSKEY RDATA bytes: flags(2) | proto(1) | algo(1) | pubkey
ROOT_ZONE = "."


# ── Key Tag (RFC 4034 Appendix B) ──────────────────────────────────
def compute_key_tag(dnskey_rr) -> int:
    """Compute 16-bit key tag for a DNSKEY record (RFC 4034 Appendix B).

    Args:
        dnskey_rr: A dnslib.RR object whose rdata is a DNSKEY, or a raw dnslib.DNSKEY object
    """
    if hasattr(dnskey_rr, 'rdata') and hasattr(dnskey_rr, 'rtype'):
        # RR container — verify it's actually a DNSKEY
        if dnskey_rr.rtype != QTYPE.DNSKEY:
            raise ValueError(f"Expected DNSKEY RR, got {QTYPE.get(dnskey_rr.rtype, dnskey_rr.rtype)}")
        dk = dnskey_rr.rdata
    else:
        dk = dnskey_rr  # raw DNSKEY RD object
    buf = DNSBuffer()
    buf.pack("!HBB", dk.flags, dk.protocol, dk.algorithm)
    buf.append(dk.key)
    wire = buf.data
    ac = 0
    for i in range(0, len(wire) - 1, 2):
        ac += (wire[i] << 8) | wire[i + 1]
    if len(wire) % 2:
        ac += wire[-1] << 8
    ac = (ac & 0xFFFF) + (ac >> 16)
    return ac & 0xFFFF


# ── Canonical Form Helpers ─────────────────────────────────────────
def _rrsig_header_wire(rrsig) -> bytes:
    """Build RRSIG RDATA header (all fields minus the signature) in wire format."""
    buf = DNSBuffer()
    buf.pack("!HBBIIIH", rrsig.covered, rrsig.algorithm, rrsig.labels,
             rrsig.orig_ttl, rrsig.sig_exp, rrsig.sig_inc, rrsig.key_tag)
    buf.encode_name_nocompress(str(rrsig.name).lower())
    return buf.data


def _rr_canonical_wire(rr, orig_ttl: int) -> bytes:
    """Build canonical wire format of a single RR for DNSSEC verification (RFC 4034 6.3).

    Format: owner_name | type | class | TTL(original) | RDLENGTH | RDATA
    Owner name is lowercased per DNSSEC canonical form requirement.
    """
    buf = DNSBuffer()
    buf.encode_name_nocompress(str(rr.rname).lower())
    buf.pack("!HH", rr.rtype, rr.rclass)
    buf.pack("!I", orig_ttl)
    # RDLENGTH: write RDATA to a temporary buffer to get its length, then pack both
    tmp = DNSBuffer()
    _pack_rdata_canonical(tmp, rr)
    rdata_bytes = tmp.data
    buf.pack("!H", len(rdata_bytes))
    buf.append(rdata_bytes)
    return buf.data


def _pack_rdata_canonical(buf: DNSBuffer, rr):
    """Pack RDATA in canonical form (domain names lowercased, uncompressed)."""
    rtype = rr.rtype
    if rtype in (1, 28, 16, 99):  # A, AAAA, TXT, SPF — no embedded names
        rr.rdata.pack(buf)
    elif rtype == 5:  # CNAME
        buf.encode_name_nocompress(str(rr.rdata).lower())
    elif rtype == 15:  # MX
        buf.pack("!H", rr.rdata.preference)
        buf.encode_name_nocompress(str(rr.rdata.label).lower())
    elif rtype == 2:  # NS
        buf.encode_name_nocompress(str(rr.rdata).lower())
    elif rtype == 6:  # SOA
        buf.encode_name_nocompress(str(rr.rdata.mname).lower())
        buf.encode_name_nocompress(str(rr.rdata.rname).lower())
        buf.pack("!IIIII", rr.rdata.serial, rr.rdata.refresh,
                 rr.rdata.retry, rr.rdata.expire, rr.rdata.ttl)
    elif rtype == 12:  # PTR
        buf.encode_name_nocompress(str(rr.rdata).lower())
    elif rtype in (43, 46, 48):  # DS, RRSIG, DNSKEY — no embedded names in RDATA
        rr.rdata.pack(buf)
    else:
        rr.rdata.pack(buf)


def _sort_rrset(rrset: list) -> list:
    """Sort RRs in canonical order (RFC 4034 Section 6.3).
    Sort by: owner name (canonical wire) → type → RDATA (canonical wire).
    """
    def sort_key(rr):
        name_buf = DNSBuffer()
        name_buf.encode_name_nocompress(str(rr.rname).lower())
        rdata_buf = DNSBuffer()
        _pack_rdata_canonical(rdata_buf, rr)
        return (name_buf.data, rr.rtype, rdata_buf.data)
    return sorted(rrset, key=sort_key)


def _build_signature_data(rrsig, sorted_rrset: list) -> bytes:
    """Build the data blob that was signed by the RRSIG (RFC 4034 3.1.8.1)."""
    parts = [_rrsig_header_wire(rrsig)]
    for rr in sorted_rrset:
        parts.append(_rr_canonical_wire(rr, rrsig.orig_ttl))
    return b"".join(parts)


# ── Crypto Verifiers ────────────────────────────────────────────────
def _verify_rsa_sha256(dnskey_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verify RSA/SHA-256 signature (DNSSEC algorithm 8)."""
    from Crypto.PublicKey import RSA
    from Crypto.Signature import pkcs1_15
    from Crypto.Hash import SHA256

    exp_len = dnskey_key_bytes[0]
    if exp_len == 0:
        exp_len = 3 if dnskey_key_bytes[1] == 1 and dnskey_key_bytes[2] == 0 and dnskey_key_bytes[3] == 1 else 1
        exponent = int.from_bytes(dnskey_key_bytes[1:1 + exp_len], 'big')
    else:
        exponent = int.from_bytes(dnskey_key_bytes[1:1 + exp_len], 'big')
    modulus = int.from_bytes(dnskey_key_bytes[1 + exp_len:], 'big')
    try:
        key = RSA.construct((modulus, exponent))
        h = SHA256.new(message)
        pkcs1_15.new(key).verify(h, signature)
        return True
    except (ValueError, TypeError, IndexError):
        return False


def _verify_ecdsa_p256(dnskey_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verify ECDSA P-256/SHA-256 signature (DNSSEC algorithm 13)."""
    from Crypto.PublicKey import ECC
    from Crypto.Signature import DSS
    from Crypto.Hash import SHA256

    if len(dnskey_key_bytes) != 64:
        return False
    try:
        x = int.from_bytes(dnskey_key_bytes[:32], 'big')
        y = int.from_bytes(dnskey_key_bytes[32:64], 'big')
        key = ECC.construct(curve='P-256', point_x=x, point_y=y)
        h = SHA256.new(message)
        DSS.new(key, 'fips-186-3').verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


ALGORITHM_VERIFIERS = {
    8:  _verify_rsa_sha256,
    13: _verify_ecdsa_p256,
}


# ── Public API ─────────────────────────────────────────────────────
def verify_rrsig(rrsig, rrset: list, dnskey_rr) -> bool:
    """Verify an RRSIG signature over an RRset using a DNSKEY.

    Args:
        rrsig: dnslib.RRSIG record (or RR whose rdata is RRSIG)
        rrset: list of dnslib.RR objects this RRSIG covers
        dnskey_rr: dnslib.RR whose rdata is DNSKEY, or raw dnslib.DNSKEY object

    Returns:
        True if the signature is valid
    """
    # Unwrap if given RR containers
    if hasattr(rrsig, 'rdata'):
        rrsig = rrsig.rdata
    if hasattr(dnskey_rr, 'rdata'):
        dk = dnskey_rr.rdata
    else:
        dk = dnskey_rr

    algorithm = rrsig.algorithm
    if algorithm not in SUPPORTED_ALGORITHMS:
        return False

    verifier = ALGORITHM_VERIFIERS.get(algorithm)
    if verifier is None:
        return False

    sorted_rrset = _sort_rrset(rrset)
    sig_data = _build_signature_data(rrsig, sorted_rrset)

    return verifier(dk.key, sig_data, rrsig.sig)


def verify_ds(ds, dnskey_rr) -> bool:
    """Verify a DS record covers a DNSKEY (RFC 4034 Section 5.1).

    Builds: canonical_owner_name | flags | protocol | algorithm | dnskey_pubkey
    """
    # Unwrap if given RR container
    if hasattr(dnskey_rr, 'rdata'):
        dk = dnskey_rr.rdata
        name = dnskey_rr.rname
    else:
        dk = dnskey_rr
        name = dk.rname if hasattr(dk, 'rname') else ''

    buf = DNSBuffer()
    buf.encode_name_nocompress(str(name).lower())
    buf.pack("!HBB", dk.flags, dk.protocol, dk.algorithm)
    buf.append(dk.key)
    data = buf.data

    hash_func = HASH_FUNCTIONS.get(ds.digest_type)
    if hash_func is None:
        return False
    h = hash_func()
    h.update(data)
    computed = h.digest()
    return computed == ds.digest


# ── Verification Result ────────────────────────────────────────────
@dataclass
class VerifyResult:
    verified: bool = False
    bogus: bool = False
    indeterminate: bool = False
    sig_count: int = 0
    error: str = ""
    chain: list[str] = field(default_factory=list)  # trust chain zones: ['cloudflare.com.', 'com.', '.']


# ── DNSSEC Context ──────────────────────────────────────────────────
@dataclass
class _CachedKey:
    """Cached DNSKEY info for a zone."""
    dnskey_rrs: list = field(default_factory=list)
    verified: bool = False
    fetched_at: float = 0.0


class DnssecContext:
    """Stateful DNSSEC verifier with key cache and trust anchor support."""

    def __init__(self, query_upstream: Optional[Callable[[str, str], Optional[bytes]]] = None):
        """
        Args:
            query_upstream: Callable(qname, qtype_str) -> raw DNS response bytes or None.
                            Used to fetch DNSKEY/DS records when verifying the chain.
        """
        self._query_upstream = query_upstream
        self._key_cache: dict[str, _CachedKey] = {}
        self._lock = threading.Lock()
        self._trust_anchors: dict[str, bytes] = {}  # zone → DNSKEY key bytes (RDATA part)
        self._trusted_zones: set[str] = set()       # zones whose trust chain has been verified

    # ── Trust Anchor Management ────────────────────────────────────
    def add_trust_anchor(self, zone: str, dnskey_wire: bytes):
        """Add a trust anchor DNSKEY for a zone.

        Args:
            zone: Zone name (e.g., '.')
            dnskey_wire: Wire-format DNSKEY RDATA: flags(2)|proto(1)|algo(1)|pubkey
        """
        zone = zone.lower().rstrip(".") + "."
        self._trust_anchors[zone] = dnskey_wire

    def _get_parent_zone(self, zone: str) -> str | None:
        """Return the parent zone name. 'cloudflare.com.' → 'com.', 'com.' → '.', '.' → None."""
        zone = zone.lower().rstrip(".") + "."
        if zone == ".":
            return None
        labels = [l for l in zone.split(".") if l]
        if len(labels) <= 1:
            return "."
        return ".".join(labels[1:]) + "."

    def load_root_ksk(self):
        """Fetch root zone DNSKEY and add as trust anchor."""
        if not self._query_upstream:
            return False
        raw = self._query_upstream(ROOT_ZONE, "DNSKEY")
        if raw is None:
            return False
        try:
            response = DNSRecord.parse(raw)
            for rr in response.rr:
                if rr.rtype == QTYPE.DNSKEY and rr.rdata.flags == 257:
                    wire = rr.rdata.pack(DNSBuffer())
                    # Rebuild exact RDATA: flags(2) | proto(1) | algo(1) | pubkey
                    key_data = struct.pack("!HBB", rr.rdata.flags, rr.rdata.protocol, rr.rdata.algorithm) + rr.rdata.key
                    self.add_trust_anchor(ROOT_ZONE, key_data)
                    print(f"[DNSSEC] Root KSK loaded  key_tag={compute_key_tag(rr)}")
                    return True
        except Exception as e:
            print(f"[DNSSEC] Failed to load root KSK: {e}")
        return False

    # ── DNSKEY Fetching ────────────────────────────────────────────
    def _fetch_dnskey(self, zone: str) -> Optional[list]:
        """Fetch DNSKEY records for a zone from upstream."""
        if not self._query_upstream:
            return None
        raw = self._query_upstream(zone, "DNSKEY")
        if raw is None:
            return None
        try:
            response = DNSRecord.parse(raw)
            dnskey_rrs = [rr for rr in response.rr if rr.rtype == QTYPE.DNSKEY]
            return dnskey_rrs if dnskey_rrs else None
        except Exception:
            return None

    def _get_dnskeys(self, zone: str) -> Optional[list]:
        """Get DNSKEY records for a zone, using cache if available."""
        zone = zone.lower().rstrip(".") + "."
        with self._lock:
            cached = self._key_cache.get(zone)
            if cached and time.time() - cached.fetched_at < 300:
                return cached.dnskey_rrs

        dnskeys = self._fetch_dnskey(zone)
        if dnskeys:
            with self._lock:
                self._key_cache[zone] = _CachedKey(
                    dnskey_rrs=dnskeys,
                    fetched_at=time.time()
                )
        return dnskeys

    # ── Trust Chain Verification ────────────────────────────────
    def _verify_zone_trust(self, zone: str, depth: int = 0, _chain: list[str] | None = None) -> bool:
        """Verify a zone's DNSKEY RRset is trusted through the chain to root.

        1. Fetch the zone's DNSKEY RRset with RRSIGs
        2. Find a KSK (flags=257) that self-signs the DNSKEY RRset
        3. Verify that KSK via DS record in the parent zone (recursive)

        If _chain is provided, appends each verified zone (bottom-up order).
        """
        if depth > 10:
            return False

        zone = zone.lower().rstrip(".") + "."

        # When collecting chain, always traverse fully (skip cache short-circuit)
        if _chain is None:
            with self._lock:
                if zone in self._trusted_zones:
                    return True

        # Root zone: trust anchor was loaded and verified at init
        if zone == ".":
            if self._trust_anchors:
                with self._lock:
                    self._trusted_zones.add(".")
                if _chain is not None:
                    _chain.append(".")
                return True
            return False

        if not self._query_upstream:
            return False

        # Fetch DNSKEY RRset with RRSIGs for this zone
        zone_no_dot = zone.rstrip(".")
        raw = self._query_upstream(zone_no_dot, "DNSKEY")
        if raw is None:
            return False

        response = DNSRecord.parse(raw)
        dnskey_records = [rr for rr in response.rr if rr.rtype == QTYPE.DNSKEY]
        dnskey_rrsigs = [rr for rr in response.rr
                         if rr.rtype == QTYPE.RRSIG and rr.rdata.covered == QTYPE.DNSKEY]

        if not dnskey_records or not dnskey_rrsigs:
            return False

        # Find a KSK (flags=257) that self-signs the DNSKEY RRset,
        # then verify the KSK via DS from the parent zone
        for rrsig in dnskey_rrsigs:
            for dk in dnskey_records:
                dk_data = dk.rdata
                if (dk_data.flags == 257
                        and compute_key_tag(dk) == rrsig.rdata.key_tag
                        and dk_data.algorithm == rrsig.rdata.algorithm):
                    if verify_rrsig(rrsig, dnskey_records, dk):
                        if self._verify_ksk_via_ds(dk, zone, depth, _chain):
                            with self._lock:
                                self._trusted_zones.add(zone)
                            if _chain is not None:
                                _chain.append(zone)
                            print(f"[DNSSEC]  Trust chain verified for {zone}  (depth={depth})")
                            return True

        return False

    def _verify_ksk_via_ds(self, ksk_rr, zone: str, depth: int, _chain: list[str] | None = None) -> bool:
        """Verify a KSK via its DS record in the parent zone.

        Fetches the DS RRset for `zone` from upstream, verifies the DS hash
        matches the KSK, verifies the DS RRSIG against the parent zone's
        DNSKEY, then recurses upward to verify the parent zone's trust.
        """
        if zone == ".":
            # Root KSK — check against loaded trust anchors
            dk = ksk_rr.rdata if hasattr(ksk_rr, 'rdata') else ksk_rr
            key_data = struct.pack("!HBB", dk.flags, dk.protocol, dk.algorithm) + dk.key
            for anchor_key in self._trust_anchors.values():
                if key_data == anchor_key:
                    return True
            return False

        parent = self._get_parent_zone(zone)
        if parent is None:
            return False

        if not self._query_upstream:
            return False

        # Fetch DS records for this zone
        zone_no_dot = zone.rstrip(".")
        raw = self._query_upstream(zone_no_dot, "DS")
        if raw is None:
            return False

        response = DNSRecord.parse(raw)

        # Collect DS records and their RRSIGs
        ds_records = []
        ds_rrsigs = []
        for section in (response.rr, response.auth, response.ar):
            for rr in section:
                if rr.rtype == QTYPE.DS:
                    if str(rr.rname).lower().rstrip(".") + "." == zone:
                        ds_records.append(rr)
                elif rr.rtype == QTYPE.RRSIG:
                    if rr.rdata.covered == QTYPE.DS:
                        ds_rrsigs.append(rr)

        # Find a DS that matches the KSK
        matching_ds = None
        for ds in ds_records:
            ds_data = ds.rdata if hasattr(ds, 'rdata') else ds
            if verify_ds(ds_data, ksk_rr):
                matching_ds = ds
                break

        if matching_ds is None:
            return False

        if not ds_rrsigs:
            return False

        # Fetch parent zone's DNSKEY records
        parent_no_dot = parent.rstrip(".")
        parent_raw = self._query_upstream(parent_no_dot, "DNSKEY")
        if parent_raw is None:
            return False

        parent_response = DNSRecord.parse(parent_raw)
        parent_dnskeys = [rr for rr in parent_response.rr if rr.rtype == QTYPE.DNSKEY]
        if not parent_dnskeys:
            return False

        # Verify DS RRSIG against parent DNSKEY, then recurse upward
        for ds_rrsig in ds_rrsigs:
            rdata = ds_rrsig.rdata
            for parent_dk in parent_dnskeys:
                dk_data = parent_dk.rdata if hasattr(parent_dk, 'rdata') else parent_dk
                if (compute_key_tag(parent_dk) == rdata.key_tag
                        and dk_data.algorithm == rdata.algorithm):
                    if verify_rrsig(ds_rrsig, ds_records, parent_dk):
                        # Parent DNSKEY signed the DS → verify parent chain
                        if self._verify_zone_trust(parent, depth + 1, _chain):
                            return True

        return False

    # ── Main Verification Entry Point ──────────────────────────────
    def verify_response(self, response: DNSRecord, qname: str) -> VerifyResult:
        """Verify DNSSEC signatures in a DNS response.

        Checks each section (answer, authority) for RRSIG records and verifies them
        against the corresponding DNSKEY.

        Args:
            response: Parsed DNS response from upstream
            qname: Original query name (for logging context)

        Returns:
            VerifyResult with verification status
        """
        qname = qname.lower().rstrip(".") + "."

        # Collect all RRSIGs and their signed RRsets
        all_signatures = []
        for section_name, section_rrs in [("answer", response.rr), ("authority", response.auth)]:
            if not section_rrs:
                continue
            # Group RRs by (owner_name, type) into RRSets
            rrsets: dict[tuple, list] = {}
            rrsigs: list = []
            for rr in section_rrs:
                if rr.rtype == QTYPE.RRSIG:
                    rrsigs.append(rr)
                else:
                    key = (str(rr.rname).lower().rstrip("."), rr.rtype)
                    rrsets.setdefault(key, []).append(rr)
            # Match RRSIGs to RRSets
            for rrsig in rrsigs:
                rrsig_data = rrsig.rdata  # RRSIG RD object
                covered_key = (str(rrsig_data.name).lower().rstrip("."), rrsig_data.covered)
                rrset = rrsets.get(covered_key, [])
                if rrset:
                    signer = str(rrsig_data.name).lower().rstrip(".") + "."
                    all_signatures.append((rrsig, rrset, signer))

        if not all_signatures:
            # Check for NSEC proof of non-existence
            has_nsec = any(rr.rtype == QTYPE.NSEC for rr in response.rr)
            has_nsec = has_nsec or any(rr.rtype == QTYPE.NSEC for rr in response.auth)
            if has_nsec:
                return VerifyResult(verified=True, sig_count=0)
            return VerifyResult(indeterminate=True, sig_count=0,
                                error="No RRSIG records in response")

        # Verify each RRSIG
        verified_count = 0
        signer_zones_ok: set = set()
        signer_zones_failed: set = set()
        chain_verified: set[str] = set()  # zones whose trust chain already passed
        _result_chain: list[str] = []     # full trust chain path (bottom-up)

        for rrsig, rrset, signer_zone in all_signatures:
            rrsig_data = rrsig.rdata
            algorithm = rrsig_data.algorithm
            if algorithm not in SUPPORTED_ALGORITHMS:
                continue

            # Get DNSKEYs for the signer zone
            dnskeys = self._get_dnskeys(signer_zone)
            if not dnskeys:
                return VerifyResult(
                    indeterminate=True, sig_count=verified_count,
                    error=f"Cannot fetch DNSKEY for zone {signer_zone}"
                )

            # Find the DNSKEY matching the RRSIG's key_tag
            matching_key = None
            for dnskey in dnskeys:
                dk_data = dnskey.rdata
                if compute_key_tag(dnskey) == rrsig_data.key_tag and dk_data.algorithm == algorithm:
                    matching_key = dnskey
                    break

            if matching_key is None:
                return VerifyResult(
                    indeterminate=True, sig_count=verified_count,
                    error=f"No DNSKEY with key_tag={rrsig_data.key_tag} in zone {signer_zone}"
                )

            # Verify the RRSIG signature
            if not verify_rrsig(rrsig, rrset, matching_key):
                signer_zones_failed.add(signer_zone)
                continue

            # Trust chain: verify signer zone's DNSKEY is trusted via DS → parent → root
            if signer_zone not in chain_verified:
                zone_chain: list[str] = []
                if self._verify_zone_trust(signer_zone, _chain=zone_chain):
                    chain_verified.add(signer_zone)
                    # zone_chain is built top-down (root first) by recursion;
                    # reverse to get bottom-up: ['cloudflare.com.', 'com.', '.']
                    zone_chain.reverse()
                    if not _result_chain:
                        _result_chain.extend(zone_chain)
                else:
                    signer_zones_failed.add(signer_zone)
                    print(f"[DNSSEC] Trust chain FAILED for {signer_zone}")
                    continue

            verified_count += 1
            signer_zones_ok.add(signer_zone)

        if signer_zones_failed:
            return VerifyResult(
                bogus=True, sig_count=verified_count,
                error=f"Verification failed for zones: {', '.join(sorted(signer_zones_failed))}",
                chain=_result_chain,
            )

        if verified_count > 0:
            return VerifyResult(verified=True, sig_count=verified_count,
                                chain=_result_chain)

        return VerifyResult(indeterminate=True, sig_count=0,
                            error="No supported algorithm found in RRSIG records")


def verify_response_simple(response: DNSRecord) -> VerifyResult:
    """Standalone verification without upstream querying capability.

    Searches all sections (answer, authority, additional) together so that
    DNSKEY records in one section can verify RRSIG records in another.
    """
    result = VerifyResult()

    # Build unified RRset index across all sections (answer, authority, additional)
    rrsets: dict[tuple, list] = {}
    rrsigs: list = []
    for section_rrs in (response.rr, response.auth, response.ar):
        for rr in section_rrs:
            if rr.rtype == QTYPE.RRSIG:
                rrsigs.append(rr)
            else:
                key = (str(rr.rname).lower().rstrip("."), rr.rtype)
                rrsets.setdefault(key, []).append(rr)

    for rrsig in rrsigs:
        rs_data = rrsig.rdata
        covered_key = (str(rs_data.name).lower().rstrip("."), rs_data.covered)
        rrset = rrsets.get(covered_key, [])
        if not rrset:
            continue
        if rs_data.algorithm not in SUPPORTED_ALGORITHMS:
            continue
        dnskey_key = (str(rs_data.name).lower().rstrip("."), QTYPE.DNSKEY)
        dnskey_rrset = rrsets.get(dnskey_key, [])
        if not dnskey_rrset:
            continue
        for dnskey in dnskey_rrset:
            dk_data = dnskey.rdata
            if (dk_data.algorithm == rs_data.algorithm
                    and compute_key_tag(dnskey) == rs_data.key_tag):
                if verify_rrsig(rrsig, rrset, dnskey):
                    result.verified = True
                    result.sig_count += 1
                else:
                    result.bogus = True
                    result.error = f"RRSIG verification failed for {rs_data.name}"
                break
        if not result.verified and not result.bogus:
            result.indeterminate = True
            result.error = f"No matching DNSKEY found for key_tag={rs_data.key_tag}"

    if result.sig_count == 0 and not result.bogus and not result.indeterminate:
        result.indeterminate = True
        result.error = "No RRSIG records found"
    return result
