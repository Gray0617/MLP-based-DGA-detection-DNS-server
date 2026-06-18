"""
DNS 缓存模块 - 用 SQLite 存查询结果，下次同样的问题直接从本地拿，不用再问上游
"""

import sqlite3
import time
from dnslib import DNSRecord, DNSError

DB_PATH = "dns_cache.db"


def init_db():
    # 建表，qname + qtype 联合主键，同一个域名+类型只保留一条记录
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS dns_cache (
                qname     TEXT    NOT NULL,
                qtype     INTEGER NOT NULL,
                response  BLOB    NOT NULL,
                cached_at REAL    NOT NULL,
                expire_at REAL    NOT NULL,
                PRIMARY KEY (qname, qtype)
            )
        """)
        conn.commit()
    print(f"[CACHE] 数据库已就绪：{DB_PATH}")


def clear_cache():
    """清空所有 DNS 缓存记录，服务器启动时调用"""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM dns_cache")
        conn.commit()
    print("[CACHE] 缓存已清空")


def cache_lookup(qname: str, qtype: int) -> bytes | None:
    # 查缓存，过期了就删掉当没有，没过期就把剩余 TTL 算出来再返回
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT response, cached_at, expire_at FROM dns_cache WHERE qname=? AND qtype=?",
            (qname, qtype)
        ).fetchone()

    if row is None:
        return None  # 根本没缓存过

    response_data, cached_at, expire_at = row
    now = time.time()

    if now >= expire_at:
        # 过期了，删掉这条记录，返回 None 让服务器去问上游
        _delete_entry(qname, qtype)
        print(f"[CACHE] 过期删除  {qname}  type={qtype}")
        return None

    # 没过期，但原始包里的 TTL 是缓存时的值，要减去已经过去的时间
    elapsed = int(now - cached_at)
    adjusted = _adjust_ttl(response_data, elapsed)
    remaining = int(expire_at - now)
    print(f"[CACHE HIT] {qname}  type={qtype}  剩余 {remaining}s")
    return adjusted


def cache_store(qname: str, qtype: int, response_data: bytes):
    # 从响应包里取最小 TTL 作为缓存有效期，任何一条记录过期了整个缓存就不能用了
    min_ttl = _get_min_ttl(response_data)

    if min_ttl is None or min_ttl <= 0:
        # 没有 Answer 记录或 TTL 为 0，不缓存
        return

    now = time.time()
    expire_at = now + min_ttl

    with sqlite3.connect(DB_PATH) as conn:
        # INSERT OR REPLACE：同一个域名+类型直接覆盖旧记录
        conn.execute(
            """
            INSERT OR REPLACE INTO dns_cache (qname, qtype, response, cached_at, expire_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (qname, qtype, response_data, now, expire_at)
        )
        conn.commit()
    print(f"[CACHE] 已缓存  {qname}  type={qtype}  TTL={min_ttl}s")


def _get_min_ttl(response_data: bytes) -> int | None:
    # 解析响应包，找所有 Answer 记录里最小的 TTL
    try:
        response = DNSRecord.parse(response_data)
        if not response.rr:
            return None
        return min(rr.ttl for rr in response.rr)
    except DNSError:
        return None


def _adjust_ttl(response_data: bytes, elapsed: int) -> bytes:
    # 把响应包里每条记录的 TTL 都减去已经过去的秒数，至少保留 1 秒
    try:
        response = DNSRecord.parse(response_data)
        for rr in response.rr:
            rr.ttl = max(1, rr.ttl - elapsed)
        for rr in response.auth:
            rr.ttl = max(1, rr.ttl - elapsed)
        for rr in response.ar:
            rr.ttl = max(1, rr.ttl - elapsed)
        return response.pack()
    except DNSError:
        # 万一解析失败，直接返回原始包，TTL 不准也比报错强
        return response_data


def _delete_entry(qname: str, qtype: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "DELETE FROM dns_cache WHERE qname=? AND qtype=?",
            (qname, qtype)
        )
        conn.commit()


def show_cache():
    # 调试用：打印当前缓存里所有未过期的记录
    now = time.time()
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT qname, qtype, expire_at FROM dns_cache WHERE expire_at > ? ORDER BY expire_at",
            (now,)
        ).fetchall()

    if not rows:
        print("[CACHE] 当前缓存为空")
        return

    print(f"[CACHE] 当前有 {len(rows)} 条记录：")
    for qname, qtype, expire_at in rows:
        remaining = int(expire_at - now)
        print(f"  {qname:<40} type={qtype}  剩余 {remaining}s")
