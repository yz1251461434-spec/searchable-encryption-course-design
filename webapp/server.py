"""一键启动：云端服务 + 客户端服务（两个独立进程）。

    python -X utf8 webapp/server.py            # 启动并打开浏览器
    python -X utf8 webapp/server.py --no-open  # 只启动
    python -X utf8 webapp/server.py --reset    # 清库重来（会删 runtime/webapp）

为什么要两个进程：这是"信任边界"的物理体现。云端进程的内存里没有私钥，
客户端进程占两个端口，浏览器只跟客户端说话。

数据在哪：runtime/webapp/cloud.db 与 client.db（SQLite 落盘，不是内存）。
启动时会自动做一次快照到 backups/（24 小时内不重复），加 --no-backup 可跳过。
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEBAPP = Path(__file__).resolve().parent
DATA = ROOT / "runtime" / "webapp"
CLOUD_PORT, CLIENT_PORT = 5100, 5101

sys.path.insert(0, str(ROOT))


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) != 0


def healthy(port: int, path: str = "/api/health") -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=1.0) as r:
            return r.status == 200
    except Exception:                              # noqa: BLE001
        return False


def wait(port: int, name: str, timeout: float = 40.0) -> None:
    start = time.time()
    while time.time() - start < timeout:
        if healthy(port):
            return
        time.sleep(0.3)
    raise SystemExit(f"{name} 未在 {timeout:.0f}s 内就绪（端口 {port}）")


def _python_exe() -> str:
    """pythonw 下 sys.executable 是 pythonw.exe —— 用它起子进程会得到一个没有控制台
    的服务，print 直接哑掉、服务起不来。服务进程必须是 python.exe。"""
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe":
        plain = exe.with_name("python.exe")
        if plain.exists():
            return str(plain)
    return str(exe)


def spawn(module: str) -> subprocess.Popen:
    """起一个服务子进程。父进程没有控制台时（桌面程序），把子进程输出接到日志，
    否则无效句柄会让服务悄无声息地失败。"""
    stdout = stderr = None
    if sys.stdout is None:
        LOG = ROOT / "runtime" / "desktop.log"
        LOG.parent.mkdir(parents=True, exist_ok=True)
        stdout = open(LOG, "a", encoding="utf-8")
        stderr = subprocess.STDOUT
    return subprocess.Popen([_python_exe(), "-X", "utf8", "-m", module],
                            cwd=str(ROOT), stdout=stdout, stderr=stderr)


def main() -> int:
    args = set(sys.argv[1:])
    if "--reset" in args and DATA.exists():
        shutil.rmtree(DATA, ignore_errors=True)
        print(f"已清空 {DATA}")

    # 启动前自动快照：一天最多一份，避免反复启动把磁盘塞满
    if "--no-backup" not in args and DATA.exists():
        try:
            from webapp import backup as backup_mod
            backup_mod.maybe_auto()
        except SystemExit:
            pass                                   # 空库首次启动，没东西可备份
        except Exception as exc:                    # noqa: BLE001
            print(f"（自动备份跳过：{exc}）")

    for port, name in ((CLOUD_PORT, "云端"), (CLIENT_PORT, "客户端")):
        if not port_free(port):
            print(f"端口 {port}（{name}）已被占用，先关掉那个进程再试")
            return 2

    print("启动云端服务…", flush=True)
    cloud = spawn("webapp.cloud_api")
    client = None
    try:
        wait(CLOUD_PORT, "云端服务")
        print("启动客户端服务…（首次会导入 12 篇语料并建索引）", flush=True)
        client = spawn("webapp.client_api")
        wait(CLIENT_PORT, "客户端服务", timeout=120)
    except (SystemExit, KeyboardInterrupt, OSError) as exc:
        print(exc)
        if client is not None:
            client.terminate()
        cloud.terminate()
        return 1

    url = f"http://127.0.0.1:{CLIENT_PORT}/"
    try:
        info = json.loads(urllib.request.urlopen(
            f"http://127.0.0.1:{CLIENT_PORT}/api/session", timeout=10).read().decode())
        print(f"文档 {len(info['documents'])} 篇 · 关键词条目 "
              f"{info['cloud']['keyword_entries']} · 链高 {info['cloud']['chain_height']}")
    except Exception as exc:                        # noqa: BLE001
        print(f"（会话信息读取失败：{exc}）")

    print(f"\n数据目录：{DATA}")
    for name in ("cloud.db", "client.db"):
        path = DATA / name
        if path.exists():
            size = path.stat().st_size
            wal = DATA / f"{name}-wal"
            extra = f"（+WAL {(wal.stat().st_size / 1024):.0f} KB 待合并）" if wal.exists() else ""
            print(f"  {name}  {size / 1024:>7.0f} KB{extra}")
    print("  请连同 keys 和 models 维护完整数据目录，使用备份功能保存快照。")

    print(f"\n打开 {url}    （Ctrl+C 结束两个服务）\n", flush=True)
    if "--no-open" not in args:
        webbrowser.open(url)

    try:
        while True:
            time.sleep(0.5)
            if cloud.poll() is not None or client.poll() is not None:
                print("某个服务已退出，整体结束")
                break
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        for proc in (client, cloud):
            if proc.poll() is None:
                proc.terminate()
        time.sleep(0.5)
        for proc in (client, cloud):
            if proc.poll() is None:
                proc.kill()
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
