"""把正在运行的本地系统导出成一份「只读快照」静态站点（用于 Cloudflare Pages）。

思路：不把 Python 后端搬到静态托管上（搬不动，也不该搬），而是**录下真实运
行时的接口应答**，再用 mock.js 在浏览器里回放。于是页面上看到的每个数字、
每条 tag、每笔交易都来自真实运行，只是不能再写。

    python -X utf8 webapp/export_static.py           # 需要两个服务在跑
    python -X utf8 webapp/export_static.py --out deploy
"""

from __future__ import annotations

import json
import shutil
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CLIENT = "http://127.0.0.1:5101"
CLOUD = "http://127.0.0.1:5100"
# 与前端 index.html/quick 按钮保持一致：静态版里点这些词一定能回放出结果
QUERIES = ["糖尿病", "视网膜病变", "反洗钱", "逾期", "欺诈交易", "血压"]

BANNER = """
<div style="padding:7px 16px; background:#fffbeb; border-bottom:1px solid #fde68a;
  color:#92400e; font-size:12.5px; text-align:center; line-height:1.5">
  在线演示版 · 数据是真实运行的快照（只读）。链路与代码可以逐步骤点开；要新增/修改/授权，请在本地运行
  <code>python -X utf8 webapp/server.py</code>
</div>
"""


def get(base: str, path: str, payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                 method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode("utf-8"))


def key_of(method: str, path: str, body: dict | None) -> str:
    if body and "query" in body:
        tag = "|".join(str(body.get(k, "")) for k in ("query", "mode", "user", "limit"))
        return f"{method} {path} {tag}"
    return f"{method} {path}"


def main() -> int:
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else ROOT / "deploy"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    session = get(CLIENT, "/api/session")
    user = session["users"][0]["address"] if session.get("users") else ""
    cases: dict[str, dict] = {}

    def record(method: str, path: str, payload: dict | None = None):
        base = CLOUD if path.startswith("/api/chain") or path.startswith("/api/summary") \
            or path.startswith("/api/keywords") or path.startswith("/api/entry") else CLIENT
        try:
            data = get(base, path, payload)
        except Exception as exc:                      # noqa: BLE001
            data = {"error": str(exc)}
        cases[key_of(method, path, payload)] = data
        return data

    print("录制会话与检索…")
    cases["GET /api/session"] = session

    # 过程可视化用的流水线定义 + 真实源码（inspect 抽取），两条都要录
    print("录制流水线代码…")
    for flow in ("search", "ingest"):
        cases[f"GET /api/pipeline?flow={flow}"] = get(CLIENT, f"/api/pipeline?flow={flow}")
        print(f"  · {flow}")

    for query in QUERIES:
        body = {"query": query, "mode": "AND", "user": user, "limit": 6}
        record("POST", "/api/search", body)
        cases[key_of("GET", f"/api/trapdoor?query={urllib.parse.quote(query)}", None)] = get(
            CLIENT, "/api/trapdoor?query=" + urllib.parse.quote(query))
        print(f"  · {query}")

    print("录制云端视角…")
    cases["GET /api/summary"] = get(CLOUD, "/api/summary")
    kw = get(CLOUD, "/api/keywords?limit=24")
    cases["GET /api/keywords?limit=24"] = kw
    for item in kw.get("items", []):
        path = f"/api/entry/{item['tag']}"
        cases[f"GET {path}"] = get(CLOUD, path)

    print("录制账本与审计…")
    cases["GET /api/chain/ledger"] = get(CLOUD, "/api/chain/ledger")
    cases["GET /api/audit?limit=60&role=cloud"] = get(CLOUD, "/api/audit?limit=60")
    cases["GET /api/audit?limit=60&role=client"] = get(CLIENT, "/api/audit?limit=60")
    cases["GET /api/grants"] = get(CLIENT, "/api/grants")

    (out / "snapshot.json").write_text(
        json.dumps({"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "cases": cases}, ensure_ascii=False, indent=1), encoding="utf-8")

    for name in ("index.html", "style.css", "app.js"):
        shutil.copy(HERE / "static" / name, out / name)

    mock = (HERE / "static" / "mock.js").read_text(encoding="utf-8")
    blob = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "cases": cases}
    mock = mock.replace("__SNAPSHOT__", json.dumps(blob, ensure_ascii=False))
    (out / "mock.js").write_text(mock, encoding="utf-8")

    html = (out / "index.html").read_text(encoding="utf-8")
    html = html.replace("<body>", "<body>" + BANNER, 1)
    html = html.replace('<script src="/app.js"></script>',
                        '<script src="/mock.js"></script>\n<script src="/app.js"></script>')
    html = html.replace("<title>可搜索加密 · 系统控制台</title>",
                        "<title>可搜索加密 · 在线演示（只读快照）</title>")
    (out / "index.html").write_text(html, encoding="utf-8")

    (out / "README.txt").write_text(
        "可搜索加密系统 · 在线演示版（只读快照）\n"
        f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        "数据来自本地真实运行，接口应答逐条录下，由 mock.js 回放。\n"
        "写操作（新增/修改/删除/授权）在此版本不可用。\n"
        "完整系统：python -X utf8 webapp/server.py\n", encoding="utf-8")

    total = sum(f.stat().st_size for f in out.iterdir())
    print(f"\n已导出到 {out}（{len(cases)} 条应答，{total / 1024:.0f} KB）")
    print("本地预览：python -m http.server 8080 --directory deploy")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
