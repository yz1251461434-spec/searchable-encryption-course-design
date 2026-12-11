"""桌面程序：一个原生窗口承载整个系统。

双击「可搜索加密系统」图标即开 —— 不出现浏览器、不用记端口、不用命令行。

内部仍然是两个独立进程（云端 5100 / 客户端 5101）。这不是偷懒：
信任边界要靠进程隔离才守得住 —— 云端进程的内存里从来没有私钥。
答辩时这一点是能被验证的（任务管理器里两个 pythonw，删掉客户端进程云端依然跑）。

    pythonw -X utf8 webapp/desktop.py            正常启动
    python  -X utf8 webapp/desktop.py --probe    自检：窗口起来后自动关闭
    python  -X utf8 webapp/desktop.py --debug    带开发者工具

日志写在 runtime/desktop.log。启动失败时会弹系统对话框告诉你去哪看。
"""

from __future__ import annotations

import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LOG = ROOT / "runtime" / "desktop.log"
TITLE = "可搜索加密系统"
WIN_W, WIN_H = 1440, 920


def _ensure_streams() -> None:
    """pythonw 下没有控制台，sys.stdout / sys.stderr 是 None —— 此时任何 print 都会
    抛 AttributeError，表现就是"双击没反应"。这里统一接到日志文件：既不崩，
    又能把意外输出留在现场。必须赶在被 import 的模块 print 之前执行。"""
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        for name in ("stdout", "stderr"):
            if getattr(sys, name) is None:
                setattr(sys, name, open(LOG, "a", encoding="utf-8", buffering=1))
    except Exception:                            # noqa: BLE001
        pass


_ensure_streams()

# 刻意放在 stream 修好之后：下面这些模块内部的 print 不会再把进程打死
import webview                                  # type: ignore  # noqa: E402

from webapp import server as srv                # noqa: E402


def log(msg: str) -> None:
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except Exception:                            # noqa: BLE001
        pass


SPLASH = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<style>
  html,body{margin:0;height:100%;}
  body{display:flex;flex-direction:column;align-items:center;justify-content:center;
       font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif;
       background:#f7f8fa;color:#1f2430;-webkit-user-select:none;}
  .ring{width:40px;height:40px;border:3px solid #e4e7ef;border-top-color:#4f46e5;
        border-radius:50%;animation:spin .85s linear infinite;margin-bottom:24px}
  @keyframes spin{to{transform:rotate(360deg)}}
  .t{font-size:15px;font-weight:650;letter-spacing:.2px}
  .s{margin-top:9px;font-size:12.5px;color:#6b7280}
  .bar{margin-top:22px;width:216px;height:3px;border-radius:2px;
       background:#e4e7ef;overflow:hidden}
  .bar i{display:block;height:100%;width:38%;border-radius:2px;background:#4f46e5;
         animation:slide 1.25s ease-in-out infinite}
  @keyframes slide{0%{transform:translateX(-110%)}100%{transform:translateX(280%)}}
  .foot{position:fixed;bottom:26px;font-size:11.5px;color:#9ca3af}
</style></head><body>
  <div class="ring"></div>
  <div class="t">正在启动本地服务</div>
  <div class="s">首次启动要导入语料并建索引，十几秒属正常</div>
  <div class="bar"><i></i></div>
  <div class="foot">数据保存在 runtime/webapp/ · 关机不会丢</div>
</body></html>"""

ERROR_TPL = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<style>
  html,body{margin:0;height:100%;}
  body{display:flex;flex-direction:column;align-items:center;justify-content:center;
       font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif;
       background:#f7f8fa;color:#1f2430;padding:0 48px;box-sizing:border-box}
  .badge{width:52px;height:52px;border-radius:14px;background:#fdecec;color:#dc2626;
         display:flex;align-items:center;justify-content:center;font-size:26px;
         font-weight:700;margin-bottom:20px}
  h1{font-size:18px;margin:0 0 10px}
  p{margin:0;font-size:13px;color:#6b7280;text-align:center;line-height:1.7;max-width:560px}
  pre{margin-top:18px;max-width:640px;max-height:220px;overflow:auto;white-space:pre-wrap;
      font-family:ui-monospace,Consolas,monospace;font-size:11.5px;color:#4b5563;
      background:#fff;border:1px solid #e4e7ef;border-radius:10px;padding:12px 14px}
  .path{margin-top:16px;font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#4f46e5}
</style></head><body>
  <div class="badge">!</div>
  <h1>__TITLE__</h1>
  <p>__DETAIL__</p>
  __EXTRA__
</body></html>"""


def error_html(title: str, detail: str, extra: str = "") -> str:
    return (ERROR_TPL.replace("__TITLE__", title)
            .replace("__DETAIL__", detail)
            .replace("__EXTRA__", f'<pre>{extra}</pre>' if extra else ""))


class Desktop:
    """窗口与服务的生命周期绑定：窗口在，服务在；窗口关，服务停。"""

    def __init__(self) -> None:
        self.win: webview.Window | None = None
        self.procs: list = []
        self.attached = False          # 连的是已在运行的实例，不该由我关掉它

    # ------------------------------------------------------------ 启动流程
    def boot(self, window: webview.Window | None = None) -> None:
        # pywebview 会把 create_window 的窗口对象作为参数传进来
        if window is not None:
            self.win = window
        try:
            self._boot()
        except SystemExit as exc:
            # srv.wait 超时抛的是 SystemExit，它继承 BaseException，不会被
            # except Exception 接住 —— 漏掉这一层，窗口就永远停在启动页上。
            log(f"启动超时：{exc}")
            self._fail("服务没有按时就绪",
                       "等了很久服务仍没响应。可能是首次建索引较慢，或后台进程被拦截。",
                       str(exc))
        except BaseException:                     # noqa: BLE001
            tb = traceback.format_exc()
            log("启动失败：\n" + tb)
            self._fail("启动过程出错",
                       "服务没能起来。下面是最后一段错误，完整日志在 runtime/desktop.log：",
                       tb[-700:])

    def _boot(self) -> None:
        # 已经有一个实例在跑：直接连过去，不重复起服务（也就不会抢端口）
        if srv.healthy(srv.CLIENT_PORT):
            log("检测到已在运行的实例，直接接管窗口")
            self.attached = True
            self._load()
            return

        log("开始启动")
        try:
            from webapp import backup as backup_mod
            backup_mod.maybe_auto()              # 24h 内不重复
            log("自动快照检查完成")
        except SystemExit:
            log("空库首次启动，跳过快照")
        except Exception as exc:                  # noqa: BLE001
            log(f"自动快照跳过：{exc}")

        for port, name in ((srv.CLOUD_PORT, "云端"), (srv.CLIENT_PORT, "客户端")):
            if not srv.port_free(port):
                self._fail(
                    f"{name}端口被占用",
                    f"端口 {port} 上已经有别的程序在监听，服务起不来。"
                    "关掉占用它的窗口或程序，再双击一次图标。",
                )
                log(f"端口 {port} 被占用，放弃启动")
                return

        log("启动云端进程")
        self.procs.append(srv.spawn("webapp.cloud_api"))
        srv.wait(srv.CLOUD_PORT, "云端服务")
        log("云端就绪")

        log("启动客户端进程")
        self.procs.append(srv.spawn("webapp.client_api"))
        srv.wait(srv.CLIENT_PORT, "客户端服务", timeout=180)
        log("客户端就绪")

        self._load()

    def _load(self) -> None:
        url = f"http://127.0.0.1:{srv.CLIENT_PORT}/"
        log(f"载入界面 {url}")
        if self.win is not None:
            self.win.load_url(url)

    def _fail(self, title: str, detail: str, extra: str = "") -> None:
        if self.win is not None:
            self.win.load_html(error_html(title, detail, extra))

    # ------------------------------------------------------------ 收尾
    def shutdown(self) -> None:
        """窗口关掉后调用：把两个服务进程一起带走，不留后台残骸。"""
        if self.attached:
            log("连接的是已有实例，不关闭它")
            return
        log("窗口关闭，停止服务")
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.terminate()
        time.sleep(0.4)
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
        log("已停止")


def main() -> int:
    args = set(sys.argv[1:])
    app = Desktop()

    app.win = webview.create_window(
        f"{TITLE} · 本地演示",
        html=SPLASH,
        width=WIN_W,
        height=WIN_H,
        min_size=(1080, 680),
        background_color="#f7f8fa",
        text_select=True,
        zoomable=True,
        confirm_close=False,
    )

    if "--probe" in args:
        threading.Timer(20.0, lambda: app.win and app.win.destroy()).start()

    try:
        webview.start(
            app.boot,
            app.win,
            debug="--debug" in args,
            private_mode=False,
            storage_path=str(ROOT / "runtime" / "webview"),
        )
    except Exception:                            # noqa: BLE001  （此处无窗口可显示）
        log("GUI 初始化失败：\n" + traceback.format_exc())
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                0,
                "程序窗口没能创建（多半是 WebView2 运行时缺失）。\n"
                "详情见 runtime\\desktop.log",
                TITLE,
                0x10,
            )
        except Exception:                        # noqa: BLE001
            pass
        app.shutdown()
        return 1

    app.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
