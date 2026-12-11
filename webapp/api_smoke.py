"""接口冒烟脚本：直接打 HTTP，验证 查询/新增/修改/授权/删除 全链路。

    python -X utf8 webapp/api_smoke.py
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

CLIENT = "http://127.0.0.1:5101"
CLOUD = "http://127.0.0.1:5100"


def call(base: str, path: str, payload=None, method=None):
    url = base + path
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=method or ("POST" if data else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return {"_status": exc.code, **json.loads(exc.read().decode("utf-8"))}


def show(ok: bool, label: str, detail: str = "") -> None:
    print(f"  {'✓' if ok else '✗'} {label}{(' — ' + detail) if detail else ''}")


def main() -> int:
    problems = 0
    print("\n[1] 会话")
    s = call(CLIENT, "/api/session")
    if "documents" not in s:
        print(s)
        return 1
    show(True, f"文档 {len(s['documents'])} 篇 · 条目 {s['cloud']['keyword_entries']} · "
               f"胶囊 {s['cloud']['capsules']}", f"root={s['root'][:12]}…")

    print("\n[2] 检索「糖尿病」")
    r = call(CLIENT, "/api/search", {"query": "糖尿病", "limit": 3})
    if "error" in r:
        show(False, "检索失败", r["error"])
        problems += 1
    else:
        show(r["verification"]["ok"], f"命中 {r['hits']}，解密 {len(r['documents'])}，"
                                      f"拒 {len(r['denied'])}",
             f"{r['total_ms']} ms，完整性 {r['verification']['completeness']}")
        show(True, "扩展分组", str([(g["base"], g["candidates"][:4]) for g in r["groups"]]))

    print("\n[3] 陷门里有没有明文")
    t = call(CLIENT, "/api/trapdoor?query=" + urllib.parse.quote("糖尿病"))
    dumped = json.dumps(t.get("trapdoor", {}), ensure_ascii=False)
    show("糖尿病" not in dumped, "陷门不含明文查询词",
         f"tags={len(t['trapdoor']['tags'])} 个，epoch={t['trapdoor']['epoch']}")

    print("\n[4] 云端库里有没有明文")
    cdb_summary = call(CLOUD, "/api/summary")
    idx = call(CLOUD, "/api/index")
    leak = "糖尿病" in json.dumps(idx, ensure_ascii=False)
    show(not leak, "云端索引不含明文关键词",
         f"{cdb_summary['index_bytes']['raw']} → {cdb_summary['index_bytes']['stored']} B")
    sample = call(CLOUD, "/api/keywords?limit=3")["items"]
    show(True, "云看到的条目", str([(x["tag"][:10] + "…", x["df"]) for x in sample]))

    print("\n[5] 新增一篇文档")
    before = len(s["documents"])
    add = call(CLIENT, "/api/docs", {
        "filename": "web_测试_新药品说明.txt",
        "text": "新增文档：糖尿病合并高血压患者，起始使用二甲双胍联合缬沙坦，"
                "监测血糖与肾功能，四周后复诊评估。"})
    ok = add.get("ok") and len(add.get("documents", [])) == before + 1
    show(bool(ok), f"文档 {before} → {len(add.get('documents', []))}",
         f"epoch={add.get('info', {}).get('epoch')} version={add.get('info', {}).get('version')}")
    problems += 0 if ok else 1
    r2 = call(CLIENT, "/api/search", {"query": "缬沙坦", "limit": 3})
    hit_new = any("新药品说明" in d["filename"] for d in r2.get("documents", []))
    show(hit_new, "新文档可被检索到")

    print("\n[6] 修改刚新增的文档（换代）")
    doc_id = [d for d in add["documents"] if "新药品说明" in d["filename"]][0]["doc_id"]
    upd = call(CLIENT, f"/api/docs/{doc_id}", {
        "text": "修改后：糖尿病合并高血压，改用达格列净联合缬沙坦，停用二甲双胍。"}, method="PUT")
    show(bool(upd.get("ok")), "修改成功",
         f"epoch={upd.get('info', {}).get('epoch')}")
    r3 = call(CLIENT, "/api/search", {"query": "达格列净", "limit": 3})
    show(any("新药品说明" in d["filename"] for d in r3.get("documents", [])),
         "修改后内容可被新陷门检索")
    old = call(CLIENT, "/api/search", {"query": "二甲双胍", "limit": 3})
    show(not any("新药品说明" in d["filename"] for d in old.get("documents", [])),
         "修改前的内容已检索不到")

    print("\n[7] 新用户 + 按文档授权")
    u = call(CLIENT, "/api/users", {"name": "受限用户-02"})["user"]
    one_doc = s["documents"][0]["doc_id"]
    g = call(CLIENT, "/api/grant", {"user": u["address"], "doc_ids": [one_doc]})
    show(bool(g.get("ok")), f"只授权 1 篇，实封装 {g['receipt'].get('wrapped_docs')} 篇")
    r4 = call(CLIENT, "/api/search", {"query": "糖尿病", "user": u["address"], "limit": 5})
    show(len(r4.get("denied", [])) > 0,
         f"该用户命中 {r4.get('hits')}、解密 {len(r4.get('documents', []))}、"
         f"被拒 {len(r4.get('denied', []))}")

    print("\n[8] 撤销")
    rv = call(CLIENT, "/api/revoke", {"user": u["address"]})
    show(bool(rv.get("ok")), "撤销成功",
         f"移除胶囊 {rv['receipt'].get('capsules_removed')} 个")
    r5 = call(CLIENT, "/api/search", {"query": "糖尿病", "user": u["address"], "limit": 3})
    blocked = "error" in r5
    show(blocked, "撤销后连检索都被链上拒绝", r5.get("error", ""))

    print("\n[9] 删除文档")
    dl = call(CLIENT, f"/api/docs/{doc_id}", method="DELETE")
    show(bool(dl.get("ok")), f"删除后剩 {len(dl.get('documents', []))} 篇",
         f"epoch={dl.get('info', {}).get('epoch')}")

    print("\n[10] 账本与审计")
    led = call(CLOUD, "/api/chain/ledger")
    show(led["verify"]["ok"], f"链高 {led['height']}，{len(led['txs'])} 笔交易",
         led["verify"]["reason"])
    au = call(CLOUD, "/api/audit?limit=5")["items"]
    show(len(au) > 0, "云端审计有记录", str([a["action"] for a in au]))

    print(f"\n结论：{'全部通过' if problems == 0 else f'{problems} 项异常'}")
    return 0 if problems == 0 else 1


if __name__ == "__main__":
    import urllib.parse
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
