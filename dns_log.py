"""
DNS 查询日志模块 - 将查询事件写入 SQLite，供仪表盘读取
"""

import sqlite3
import time

# 与缓存共用 dns_cache.db，另建 query_log 表
LOG_DB = "dns_cache.db"


def init_log_table():
    with sqlite3.connect(LOG_DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS query_log (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL    NOT NULL,
                client_ip TEXT    NOT NULL,
                qname     TEXT    NOT NULL,
                qtype     TEXT    NOT NULL,
                source    TEXT    NOT NULL,
                prob      REAL
            )
        """)
        conn.commit()
    print("[LOG] Query log table ready")


def log_event(client_ip: str, qname: str, qtype: str, source: str, prob: float = None):
    # source 取值: "upstream"(上游) | "cache"(缓存) | "blocked"(拦截)
    try:
        with sqlite3.connect(LOG_DB) as conn:
            conn.execute(
                "INSERT INTO query_log (timestamp, client_ip, qname, qtype, source, prob) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), client_ip, qname, qtype, source, prob)
            )
            conn.commit()
    except Exception as e:
        print(f"[LOG] Failed to write event: {e}")


def get_stats() -> dict:
    # 汇总统计，供仪表盘顶部卡片展示
    try:
        with sqlite3.connect(LOG_DB) as conn:
            total     = conn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0]
            cached    = conn.execute("SELECT COUNT(*) FROM query_log WHERE source='cache'").fetchone()[0]
            blocked   = conn.execute("SELECT COUNT(*) FROM query_log WHERE source='blocked'").fetchone()[0]
            upstream  = conn.execute("SELECT COUNT(*) FROM query_log WHERE source='upstream'").fetchone()[0]

        cache_rate = round(cached / total * 100, 1) if total > 0 else 0.0
        return {
            "total":      total,
            "upstream":   upstream,
            "cached":     cached,
            "blocked":    blocked,
            "cache_rate": cache_rate,
        }
    except Exception:
        return {"total": 0, "upstream": 0, "cached": 0, "blocked": 0, "cache_rate": 0.0}


def get_recent(n: int = 100) -> list[dict]:
    # 最近 n 条查询记录，按时间倒序
    try:
        with sqlite3.connect(LOG_DB) as conn:
            rows = conn.execute(
                "SELECT timestamp, client_ip, qname, qtype, source, prob "
                "FROM query_log ORDER BY id DESC LIMIT ?",
                (n,)
            ).fetchall()

        result = []
        for ts, client_ip, qname, qtype, source, prob in rows:
            result.append({
                "time":      time.strftime("%H:%M:%S", time.localtime(ts)),
                "client_ip": client_ip,
                "qname":     qname,
                "qtype":     qtype,
                "source":    source,
                "prob":      f"{prob:.2f}" if prob is not None else "-",
            })
        return result
    except Exception:
        return []


def clear_log():
    # 清空日志表，演示时用
    with sqlite3.connect(LOG_DB) as conn:
        conn.execute("DELETE FROM query_log")
        conn.commit()
    print("[LOG] Query log cleared")
