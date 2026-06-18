"""
start.py — 一键启动 DNS 服务器 + 仪表盘
用法: python start.py
"""
import signal
import sys
import time
import subprocess
import webbrowser

DASHBOARD_URL = "http://127.0.0.1:5500"

# ── 依赖检查 ─────────────────────────────────────────────────────

REQUIRED = {
    "dnslib": "dnslib",
    "flask":  "flask",
    "torch":  "torch",
}


def check_dependencies():
    missing = []
    for module, package in REQUIRED.items():
        try:
            __import__(module)
        except ImportError:
            missing.append(package)

    if missing:
        print("[ERROR] 以下依赖未安装:")
        for pkg in missing:
            print(f"    pip install {pkg}")
        print()
        print(f"一键安装: pip install {' '.join(missing)}")
        sys.exit(1)

    print("[OK] 所有依赖已就绪")


# ── 清理子进程 ───────────────────────────────────────────────────

_shutdown = False
_children: list[subprocess.Popen] = []


def _on_signal(signum, frame):
    global _shutdown
    _shutdown = True


def _terminate_all():
    """依次终止所有子进程，等它们结束后再退出"""
    print("\n[STOP] Shutting down...")
    for proc in _children:
        if proc.poll() is None:
            proc.terminate()
    for proc in _children:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    print("[STOP] All services stopped")


# ── 主入口 ───────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("  DNS Server Launcher")
    print("=" * 50)
    print()

    check_dependencies()
    print()

    # 注册信号处理，确保 Ctrl+C 能干净退出
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    _children.append(subprocess.Popen(
        [sys.executable, "dns_server.py"],
        stdout=None, stderr=None,
    ))
    print(f"[START] DNS Server  → port 5300  (pid={_children[0].pid})")

    _children.append(subprocess.Popen(
        [sys.executable, "run_dashboard.py"],
        stdout=None, stderr=None,
    ))
    print(f"[START] Dashboard   → port 5500  (pid={_children[1].pid})")

    print()
    print("Waiting for services to start...", end=" ", flush=True)
    time.sleep(2)
    print("done")

    print(f"\nOpening dashboard: {DASHBOARD_URL}")
    webbrowser.open(DASHBOARD_URL)

    print()
    print("Both services are running. Press Ctrl+C to stop everything.")
    print("-" * 50)

    try:
        # 用轮询代替 wait()，能正确响应 Ctrl+C
        while not _shutdown:
            # 检查子进程是否还活着，任一退出则结束
            for proc in _children:
                if proc.poll() is not None:
                    _shutdown = True
                    break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        _terminate_all()
