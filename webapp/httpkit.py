"""极简 JSON-over-HTTP 工具箱（标准库 ThreadingHTTPServer）。

不引 Flask 的原因：整个项目"clone 下来 python 就能跑"，课程答辩现场不需要
配虚拟环境。代价是路由要自己写，但这里总共不到 200 行。
"""

from __future__ import annotations

import json
import mimetypes
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Dict, List, Tuple
from urllib.parse import parse_qs, urlparse


class Request:
    def __init__(self, method: str, path: str, query: Dict[str, List[str]],
                 body: bytes, headers):
        self.method = method
        self.path = path
        self.query = query
        self.raw = body
        self.headers = headers

    @property
    def json(self) -> dict:
        if not self.raw:
            return {}
        try:
            return json.loads(self.raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def q(self, key: str, default=None):
        values = self.query.get(key)
        return values[0] if values else default

    def qi(self, key: str, default: int = 0) -> int:
        try:
            return int(self.q(key, default))
        except (TypeError, ValueError):
            return default


class Router:
    def __init__(self):
        self.routes: List[Tuple[str, re.Pattern, Callable]] = []

    def add(self, method: str, pattern: str, handler: Callable) -> None:
        self.routes.append((method.upper(), re.compile("^" + pattern + "$"), handler))

    def _reg(self, method: str, pattern: str, handler: Callable | None):
        """既可当装饰器（@router.get），也可直接传 handler。"""
        def deco(fn):
            self.add(method, pattern, fn)
            return fn
        return deco(handler) if handler is not None else deco

    def get(self, pattern: str, handler: Callable | None = None):
        return self._reg("GET", pattern, handler)

    def post(self, pattern: str, handler: Callable | None = None):
        return self._reg("POST", pattern, handler)

    def put(self, pattern: str, handler: Callable | None = None):
        return self._reg("PUT", pattern, handler)

    def delete(self, pattern: str, handler: Callable | None = None):
        return self._reg("DELETE", pattern, handler)

    def dispatch(self, req: Request):
        allowed = set()
        for method, rx, handler in self.routes:
            m = rx.match(req.path)
            if not m:
                continue
            allowed.add(method)
            if method == req.method:
                return handler(req, **m.groupdict())
        return {"error": f"未知接口：{req.method} {req.path}", "hint": sorted(allowed)}

    def matched(self, req: Request) -> bool:
        return any(rx.match(req.path) for _, rx, _ in self.routes)


def serve(router: Router, *, port: int, host: str = "127.0.0.1",
          static_dir: Path | None = None, name: str = "service",
          quiet: bool = False) -> None:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"se-webapp/{name}"

        def log_message(self, fmt, *args):        # 关掉逐请求日志，保留错误
            if not quiet and not str(fmt).startswith('"GET /static'):
                sys.stderr.write("[%s] %s\n" % (name, fmt % args))

        # ---------------- 基础响应 ----------------
        def _send(self, status: int, payload: bytes, ctype: str,
                  extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def json_out(self, data, status: int = 200) -> None:
            body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8")

        # ---------------- 静态文件 ----------------
        def static(self, path: str) -> bool:
            if static_dir is None:
                return False
            rel = path.lstrip("/") or "index.html"
            target = (static_dir / rel).resolve()
            try:
                target.relative_to(static_dir.resolve())
            except ValueError:
                return False
            if target.is_dir():
                target = target / "index.html"
            if not target.is_file():
                return False
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or target.suffix in (".js", ".css", ".svg", ".json"):
                ctype += "; charset=utf-8"
            self._send(200, target.read_bytes(), ctype)
            return True

        # ---------------- 路由 ----------------
        def do_GET(self):
            self._handle("GET")

        def do_HEAD(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PUT(self):
            self._handle("PUT")

        def do_DELETE(self):
            self._handle("DELETE")

        def do_OPTIONS(self):
            self._send(204, b"", "text/plain")

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if method == "GET" and not router.matched(Request(method, path, {}, b"", self.headers)):
                if self.static(path if path != "/" else "/index.html"):
                    return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            req = Request(method, path, parse_qs(parsed.query), body, self.headers)
            try:
                result = router.dispatch(req)
                if isinstance(result, tuple):
                    data, status = result
                    self.json_out(data, status)
                else:
                    self.json_out(result)
            except PermissionError as exc:
                self.json_out({"error": str(exc), "kind": "permission"}, 403)
            except (KeyError, FileNotFoundError) as exc:
                self.json_out({"error": str(exc), "kind": "not_found"}, 404)
            except ValueError as exc:
                self.json_out({"error": str(exc), "kind": "bad_request"}, 400)
            except Exception as exc:                       # noqa: BLE001
                traceback.print_exc()
                self.json_out({"error": f"{type(exc).__name__}: {exc}"}, 500)

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"[{name}] http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
