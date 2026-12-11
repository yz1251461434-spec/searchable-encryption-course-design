#!/usr/bin/env python3
"""git 自动同步守护进程：保存即提交、提交即推送、定时拉取队友改动。

设计要点（为什么不是简单的 inotify/watchdog）：
  1. 只用标准库。三人小组环境不统一，装 watchdog 会有人卡住。
  2. 用 `git status --porcelain` 做变更检测，而不是文件 mtime 扫描。
     这样 .gitignore 天然生效，runtime/ 里的密文和链数据不会污染提交。
  3. 去抖（debounce）：检测到变更后要静默 N 秒才提交，避免把
     编辑器"分步保存"（先清空再写入）的中间状态提交进去。
  4. 推送失败不丢工作：先本地提交，失败后按指数退避重试；
     用 `@{u}..HEAD` 统计未推送提交，下一轮继续补推。
  5. 拉取用 `--rebase`，失败即 abort 并告警，绝不自动 merge 出冲突标记。

用法：
    python sync.py                 # 守护：保存后 3 秒自动提交并推送
    python sync.py --debounce 5    # 改去抖时间
    python sync.py --no-pull       # 只推不拉（怕冲突时用）
    python sync.py --once          # 只同步一次就退出（可挂到 git hook）
    python sync.py --dry-run       # 只打印将要做什么，不落任何提交
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_PATH = ROOT / "runtime" / "sync.log"

# Windows 下 subprocess 拉起 git 不弹黑窗
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def git(*args: str, check: bool = False, timeout: int = 120) -> tuple[int, str]:
    """执行 git 命令，返回 (returncode, stdout+stderr)。"""
    cmd = ["git", "-c", "core.quotepath=false", *args]
    try:
        proc = subprocess.run(
            cmd, cwd=str(ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return 124, f"git {args[0]} 超时（{timeout}s）"
    except FileNotFoundError:
        return 127, "找不到 git，请先安装 Git 并加入 PATH"
    out = (proc.stdout or "") + (proc.stderr or "")
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} 失败：{out.strip()}")
    # 注意：这里不能 strip。porcelain 的状态行以空格开头（" M file"），
    # 一旦 strip 就会把 X 列吃掉，导致路径整体左移一位。
    return proc.returncode, out


def log(msg: str) -> None:
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    print(line, flush=True)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def status_signature() -> str:
    """当前工作区状态的指纹；空串表示干净。

    用 -z + --no-renames：NUL 分隔、路径不做引号转义，中文名和
    "重命名"记录都不会把路径偏移搞错（-z 下路径固定从下标 3 开始）。
    """
    rc, out = git("status", "--porcelain", "-z", "--no-renames")
    if rc != 0:
        return f"__error__:{out}"
    return out


def changed_paths(sig: str) -> list[str]:
    if not sig or sig.startswith("__error__"):
        return []
    paths = []
    for entry in sig.split("\0"):
        if len(entry) < 4:
            continue
        paths.append(entry[3:])                # "XY " 之后即路径
    return paths


def ahead_count() -> int:
    """未推送的本地提交数；无上游时返回 -1。"""
    rc, out = git("rev-list", "--count", "@{u}..HEAD")
    if rc != 0:
        return -1
    try:
        return int(out.strip())
    except ValueError:
        return -1


def has_upstream() -> bool:
    rc, _ = git("rev-parse", "--abbrev-ref", "@{u}")
    return rc == 0


def behind_count() -> int:
    rc, out = git("rev-list", "--count", "HEAD..@{u}")
    if rc != 0:
        return 0
    try:
        return int(out.strip())
    except ValueError:
        return 0


def build_message(paths: list[str]) -> str:
    shown = ", ".join(Path(p).name for p in paths[:3])
    more = f" 等 {len(paths)} 个文件" if len(paths) > 3 else ""
    return f"auto-sync: 更新 {shown}{more}"


def do_sync(args, reason: str) -> bool:
    """提交并推送。返回是否一切正常（推送成功或无需推送）。"""
    sig = status_signature()
    if sig.startswith("__error__"):
        log(f"✗ git status 失败：{sig}")
        return False

    dirty = bool(sig.strip())
    ahead = ahead_count()

    if not dirty and ahead <= 0:
        # 工作区干净也可能只是"自己没改"，别人改了需要拉下来
        if args.pull and not args.dry_run and has_upstream():
            do_pull(args)
        return True

    if args.dry_run:
        if dirty:
            log(f"[dry-run] 将提交 {len(changed_paths(sig))} 个文件（{reason}）")
        if ahead > 0:
            log(f"[dry-run] 将推送 {ahead} 个本地提交")
        return True

    if dirty:
        paths = changed_paths(sig)
        rc, out = git("add", "-A")
        if rc != 0:
            log(f"✗ git add 失败：{out}")
            return False
        rc, out = git("commit", "-m", build_message(paths))
        if rc != 0:
            if "nothing to commit" in out or "no changes added" in out:
                pass
            else:
                log(f"✗ git commit 失败：{out}")
                return False
        else:
            log(f"✓ 已提交 {len(paths)} 个文件（{reason}）：{build_message(paths)}")

    if not has_upstream():
        log("⚠ 当前分支没有上游，跳过推送（先执行一次 git push -u origin main）")
        return False

    # 推之前先同步远端，减少 non-fast-forward 冲突
    if args.pull:
        if behind_count() > 0:
            do_pull(args)

    rc, out = git("push", timeout=180)
    if rc == 0:
        log("✓ 已推送到 origin")
        return True

    if "non-fast-forward" in out or "rejected" in out or "fetch first" in out:
        log("⚠ 远端有新提交，先 rebase 再重推")
        if do_pull(args):
            rc2, out2 = git("push", timeout=180)
            if rc2 == 0:
                log("✓ rebase 后推送成功")
                return True
            out = out2
    tail = out.strip().splitlines()[-1] if out.strip() else "未知错误"
    log(f"✗ 推送失败（本地提交已保留，稍后重试）：{tail}")
    return False


def do_pull(args) -> bool:
    """fetch + rebase。返回是否成功（含'无需更新'）。"""
    rc, out = git("fetch", "--quiet", "--prune", timeout=180)
    if rc != 0:
        log(f"✗ fetch 失败（网络/代理？）：{out.strip().splitlines()[-1] if out.strip() else ''}")
        return False
    if behind_count() <= 0:
        return True
    if args.dry_run:
        log(f"[dry-run] 将 rebase 拉取 {behind_count()} 个远端提交")
        return True
    rc, out = git("pull", "--rebase", "--autostash", timeout=180)
    if rc == 0:
        log(f"↓ 已拉取队友提交（rebase 干净）")
        return True
    # 冲突：立刻中止，把仓库恢复到可操作状态，交给人处理
    git("rebase", "--abort")
    log("✗ rebase 冲突，已 abort。请手动处理：git status → 解决 → git rebase --continue")
    return False


def watch(args) -> int:
    log("=" * 62)
    log(f"自动同步已启动  仓库={ROOT.name}  去抖={args.debounce}s  "
        f"拉取间隔={args.pull_interval}s  pull={'on' if args.pull else 'off'}")
    log("按 Ctrl+C 停止。日志同时写入 runtime/sync.log")
    log("=" * 62)

    last_sig = status_signature()
    pending_since: float | None = time.time() if last_sig.strip() else None
    last_pull = time.time()
    push_backoff = 0.0
    next_push_at = 0.0

    try:
        while True:
            time.sleep(args.interval)
            sig = status_signature()

            if sig != last_sig:
                last_sig = sig
                pending_since = time.time() if sig.strip() else None
                continue

            now = time.time()

            # 稳定 && 有变更 && 过了去抖窗口 → 同步
            if pending_since and now - pending_since >= args.debounce:
                if now >= next_push_at:
                    ok = do_sync(args, reason="文件保存")
                    pending_since = None
                    last_sig = status_signature()
                    if ok:
                        push_backoff = 0.0
                        next_push_at = 0.0
                        last_pull = now
                    else:
                        push_backoff = min(max(push_backoff * 2, 10), 300)
                        next_push_at = now + push_backoff
                        log(f"  ↻ {push_backoff:.0f}s 后重试推送")

            # 纯本地提交待推（上次推失败）
            elif pending_since is None and ahead_count() > 0 and now >= next_push_at:
                ok = do_sync(args, reason="补推")
                if ok:
                    push_backoff = 0.0
                    next_push_at = 0.0
                else:
                    push_backoff = min(max(push_backoff * 2, 10), 300)
                    next_push_at = now + push_backoff

            # 定时拉取队友改动
            if args.pull and now - last_pull >= args.pull_interval:
                last_pull = now
                if not last_sig.strip():
                    do_pull(args)
                    last_sig = status_signature()
    except KeyboardInterrupt:
        log("已停止自动同步。未提交的改动仍在工作区，随时可以手动提交。")
        return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="git 自动同步：保存即提交、提交即推送、定时拉取",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--debounce", type=float, default=3.0, help="变更静默多少秒后提交")
    ap.add_argument("--interval", type=float, default=1.0, help="轮询间隔（秒）")
    ap.add_argument("--pull", dest="pull", action="store_true", default=True, help="自动拉取队友提交")
    ap.add_argument("--no-pull", dest="pull", action="store_false", help="只推不拉")
    ap.add_argument("--pull-interval", type=float, default=60.0, help="定时拉取间隔（秒）")
    ap.add_argument("--once", action="store_true", help="只同步一次就退出")
    ap.add_argument("--dry-run", action="store_true", help="只演练，不产生提交")
    args = ap.parse_args()

    if not (ROOT / ".git").exists():
        log(f"✗ {ROOT} 不是 git 仓库根目录")
        return 1

    rc, out = git("rev-parse", "--show-toplevel")
    if rc != 0:
        log(f"✗ git 不可用：{out}")
        return 1

    if args.once or args.dry_run:            # dry-run 只跑一轮，不进守护循环
        return 0 if do_sync(args, reason="单次同步") else 1
    return watch(args)


if __name__ == "__main__":
    sys.exit(main())
