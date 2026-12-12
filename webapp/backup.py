"""数据快照与还原：让"关机/换机/重装"不再等于"数据没了"。

为什么不能直接复制 .db 文件
--------------------------
数据库开了 WAL 模式，最新写入可能还在 cloud.db-wal 里，直接 copy 会得到
一个"缺了最后几次事务"的库。这里用 SQLite 的在线 backup API，由引擎自己
把 WAL 合并进快照，服务运行时也可以安全备份。

快照内容
--------
    cloud.db   云端 10 张表：密文、加密索引、倒排、胶囊、账本、审计
    client.db  客户端 6 张表：明文、密钥、用户、授权
    models/    语料共现模型
    keys/      拥有者密钥环、KEM 私钥、用户密钥文件

⚠ keys/ 里有主密钥与 KEM 私钥，快照文件等同于"整套系统的钥匙"，
  不要放进代码仓库、不要发群、不要传网盘公开链接。

用法
----
    python -X utf8 webapp/backup.py                # 立刻备份一份
    python -X utf8 webapp/backup.py --list         # 看现有快照
    python -X utf8 webapp/backup.py --restore 文件名.zip
    python -X utf8 webapp/backup.py --auto         # 供 server.py 调用（24h 内不重复）
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "runtime" / "webapp"
BACKUP_DIR = ROOT / "backups"
KEEP = 12                       # 最多保留 12 份（约 12 天）
DATABASES = ("cloud.db", "client.db")


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _snapshot_db(src: Path, dst: Path) -> None:
    """在线备份：由 SQLite 自己把 WAL 内容合并进目标文件。

    注意不能用 with 语句：sqlite3 的上下文管理器只提交事务、不关连接，
    连接不关就会霸占文件句柄，临时目录随后删不掉（Windows 上是硬错误）。
    """
    s = sqlite3.connect(str(src))
    d = sqlite3.connect(str(dst))
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def snapshot(tag: str = "manual") -> Path:
    """生成一份快照，返回 zip 路径。服务在跑也没关系。"""
    if not DATA.exists():
        raise SystemExit(f"数据目录不存在：{DATA}\n先运行一次系统再备份。")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    target = BACKUP_DIR / f"se-data-{_stamp()}-{tag}.zip"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        staged = tmp_path / "payload"
        staged.mkdir()
        saved = []
        for name in DATABASES:
            src = DATA / name
            if not src.exists():
                continue
            _snapshot_db(src, staged / name)
            saved.append((name, (staged / name).stat().st_size))
        keys_dir = DATA / "keys"
        keys_count = 0
        if keys_dir.exists():
            shutil.copytree(keys_dir, staged / "keys")
            keys_count = len(list(keys_dir.glob("*.json")))

        if (DATA / "models").is_dir():
            shutil.copytree(DATA / "models", staged / "models")
        if not saved:
            raise SystemExit("没有可备份的数据库（数据目录里是空的）")

        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(staged.rglob("*")):
                if item.is_file():
                    zf.write(item, item.relative_to(staged).as_posix())

        info = " · ".join(f"{n} {size / 1024:.0f} KB" for n, size in saved)
        print(f"已备份 → {target}")
        print(f"  内容：{info} · keys/ {keys_count} 个密钥文件")
        print(f"  大小：{target.stat().st_size / 1024:.0f} KB")

    _prune()
    return target


def _prune() -> None:
    snaps = sorted(BACKUP_DIR.glob("se-data-*.zip"))
    for old in snaps[:-KEEP]:
        old.unlink(missing_ok=True)


def list_snapshots() -> List[Path]:
    if not BACKUP_DIR.exists():
        return []
    return sorted(BACKUP_DIR.glob("se-data-*.zip"))


def restore(zip_path: Path, force: bool = False) -> None:
    """从快照还原。要求服务已停止，避免两个进程同时写同一个库。"""
    zip_path = zip_path if zip_path.is_absolute() else (BACKUP_DIR / zip_path)
    if not zip_path.exists():
        matches = list_snapshots()
        raise SystemExit(f"找不到快照：{zip_path}\n可用：{[m.name for m in matches[-5:]]}")

    if not force and _ports_busy():
        raise SystemExit("检测到服务仍在运行（5100/5101 占用）。\n"
                         "先关掉服务窗口再还原，否则会写出一个被覆盖一半的库。\n"
                         "确认要强行还原可加 --force。")

    DATA.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(tmp)
        staged = Path(tmp)
        for name in DATABASES:
            src = staged / name
            if src.exists():
                for suffix in ("", "-wal", "-shm"):
                    (DATA / f"{name}{suffix}").unlink(missing_ok=True)
                shutil.copy2(src, DATA / name)
        keys_src = staged / "keys"
        if keys_src.exists():
            keys_dst = DATA / "keys"
            if keys_dst.exists():
                shutil.rmtree(keys_dst)
            shutil.copytree(keys_src, keys_dst)
        model = staged / "models" / "cooc.json"
        dest = DATA / "models" / "cooc.json"
        if model.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(model, dest)
        elif (staged / "client.db").exists():
            # Older snapshots did not include the co-occurrence model.
            sys.path.insert(0, str(ROOT))
            from se.index.tokenizer import Tokenizer
            from se.expansion.embedding import CooccurrenceExpander
            db = sqlite3.connect(str(DATA / "client.db"))
            try:
                texts = [row[0] for row in db.execute("SELECT text FROM documents_plain")]
            finally:
                db.close()
            CooccurrenceExpander(CooccurrenceExpander.build_model(texts, Tokenizer())).save(dest)
    print(f"已从 {zip_path.name} 还原到 {DATA}")
    print("  下一步：python -X utf8 webapp/server.py")


def _ports_busy() -> bool:
    import socket
    for port in (5100, 5101):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
    return False


def maybe_auto(max_age_hours: float = 24.0) -> Path | None:
    """启动时调用：距上次自动快照不足 max_age_hours 就跳过。"""
    snaps = list_snapshots()
    if snaps:
        newest = snaps[-1]
        age = time.time() - newest.stat().st_mtime
        if age < max_age_hours * 3600:
            return None
    return snapshot(tag="auto")


def main() -> int:
    ap = argparse.ArgumentParser(description="数据快照与还原")
    ap.add_argument("--list", action="store_true", help="列出已有快照")
    ap.add_argument("--restore", metavar="ZIP", help="从指定快照还原")
    ap.add_argument("--force", action="store_true", help="服务运行时也强行还原")
    ap.add_argument("--auto", action="store_true", help="24 小时内不重复备份")
    args = ap.parse_args()

    if args.list:
        snaps = list_snapshots()
        if not snaps:
            print(f"还没有快照（目录 {BACKUP_DIR}）")
            return 0
        print(f"共 {len(snaps)} 份快照，位于 {BACKUP_DIR}")
        for s in snaps:
            at = time.strftime("%Y-%m-%d %H:%M", time.localtime(s.stat().st_mtime))
            print(f"  {s.name}   {s.stat().st_size / 1024:>7.0f} KB   {at}")
        return 0

    if args.restore:
        restore(Path(args.restore), force=args.force)
        return 0

    if args.auto:
        made = maybe_auto()
        print("今日已有快照，跳过。" if made is None else "")
        return 0

    snapshot()
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
