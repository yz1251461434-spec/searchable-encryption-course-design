"""实验脚本：采集报告需要的数据，输出 Markdown 表格。

    python -X utf8 experiments/bench.py

覆盖八组实验：
  E1 索引规模与构建开销（文档数 4/8/12）
  E2 单次查询的耗时分解（陷门/云端/验证/解密）
  E3 AI 关键词扩展对召回率与准确率的影响
  E4 结果验证的安全有效性（三类篡改 + 未授权访问）
  E5 索引压缩：差分编码 + Elias-Fano 的实际收益
  E6 每文档 KEM 细粒度授权的粒度与开销
  E7 链上验证成本：全量重算 vs 链下证明（O(n) → O(1)）
  E8 扩展与访问模式的离线统计（复用 E3）
"""

from __future__ import annotations

import json
import platform
import math
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from experiments.leakage import report
from se.cloud import CloudServer                                   # noqa: E402
from se.config import CORPUS_DIR, Settings                          # noqa: E402
from se.index import compression                                    # noqa: E402
from se.index.tokenizer import Tokenizer                           # noqa: E402
from tests.helpers import System                                   # noqa: E402

QUERIES = ["糖尿病", "视网膜病变", "逾期", "反洗钱", "欺诈交易", "血糖"]


def load_corpus(limit: int | None = None) -> dict:
    files = sorted(CORPUS_DIR.glob("*.txt"))
    if limit:
        files = files[:limit]
    return {p.name: p.read_text(encoding="utf-8") for p in files}


def ground_truth(docs: dict, query: str) -> set:
    """朴素真值：明文包含该查询词（归一化后）即算相关。"""
    return {name for name, text in docs.items() if query in Tokenizer.normalize(text)}


def f1(precision: float, recall: float) -> float:
    return 0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall)


# ---------------------------------------------------------------- E1
def experiment_scale(tmp_root: Path) -> list[dict]:
    rows = []
    for n in (4, 8, 12):
        docs = load_corpus(n)
        base = tmp_root / f"n{n}"
        t0 = time.perf_counter()
        system = System(base, Settings(), docs, grant=False)
        build_ms = (time.perf_counter() - t0) * 1000
        payload = system.cloud.get_index()
        cipher_bytes = sum(v["size"] for v in system.cloud.manifest().values())
        plain_bytes = sum(len(t.encode("utf-8")) for t in docs.values())
        rows.append({
            "docs": len(docs),
            "keywords": payload["meta"]["keyword_count"],
            "build_ms": round(build_ms, 1),
            # 落盘体积：压缩后实际写盘字节（cloud.get_index 会自动解压，故不能直接量它）
            "index_kb": round(system.cloud.index_sizes["stored"] / 1024, 1),
            "index_raw_kb": round(system.cloud.index_sizes["raw"] / 1024, 1),
            "plain_kb": round(plain_bytes / 1024, 1),
            "cipher_kb": round(cipher_bytes / 1024, 1),
            "expansion": round((cipher_bytes - plain_bytes) / plain_bytes * 100, 1),
        })
    return rows


# ---------------------------------------------------------------- E2
def experiment_latency(tmp_root: Path) -> list[dict]:
    docs = load_corpus()
    system = System(tmp_root / "lat", Settings(), docs)
    timings = {k: [] for k in ("trapdoor_ms", "cloud_ms", "verify_ms", "decrypt_ms", "total_ms")}
    for query in QUERIES:
        for _ in range(3):
            res = system.user.search(query, limit=5)
            for key in timings:
                timings[key].append(res["timing"][key])
    return [{"query": " / ".join(QUERIES[:3]) + " …",
             **{k: round(statistics.mean(v), 2) for k, v in timings.items()},
             "p95_total": round(sorted(timings["total_ms"])[math.ceil(len(timings["total_ms"]) * 0.95) - 1], 2)}]


# ---------------------------------------------------------------- E3
def experiment_expansion(tmp_root: Path) -> list[dict]:
    docs = load_corpus()
    rows = []
    traces = []
    for enabled in (False, True):
        trace = {}
        traces.append(trace)
        base = tmp_root / ("exp_on" if enabled else "exp_off")
        settings = Settings(expansion_enabled=enabled)
        system = System(base, settings, docs)
        tp = fp = fn = 0
        hit_count = 0
        for query in QUERIES:
            truth = ground_truth(docs, query)
            res = system.user.search(query, limit=20)
            got = {d["filename"] for d in res["documents"]}
            tp += len(got & truth)
            fp += len(got - truth)
            fn += len(truth - got)
            if not res["verification"]["ok"]:
                raise RuntimeError(res["verification"]["reasons"])
            trace[query] = (len(set(res["trapdoor"]["tags"])), len(res["bundle"]["hits"]))
            hit_count += len(got)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        rows.append({
            "expansion": "开" if enabled else "关",
            "tags": sum(t for t, _ in trace.values()),
            "avg_hits": round(hit_count / len(QUERIES), 1),
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "f1": round(f1(precision, recall), 3),
        })
    lengths = [len(e["docs"]) for e in system.cloud.get_index()["entries"].values()]
    rows[0]["report"] = report(traces, lengths)
    return rows


# ---------------------------------------------------------------- E4
def experiment_security(tmp_root: Path) -> list[dict]:
    docs = load_corpus()
    system = System(tmp_root / "sec", Settings(), docs)
    user, cloud = system.user, system.cloud
    rows = []

    ok = 0
    for _ in range(5):
        bundle = cloud.search(user.trapdoor("糖尿病"), "full")
        bad = CloudServer.tamper_truncate_bundle(bundle, keep=1)
        ok += 0 if user.verify(bad)["ok"] else 1
    rows.append({"attack": "截断结果（漏返回）", "trials": 5, "detected": ok})

    ok = 0
    for i in range(5):
        victim = cloud.search(user.trapdoor("糖尿病"), "full")["hits"][0]
        cloud.tamper_drop_posting(victim)
        ok += 0 if user.verify(cloud.search(user.trapdoor("血糖"), "full"))["ok"] else 1
        cloud.restore_index()
    rows.append({"attack": "删改倒排条目", "trials": 5, "detected": ok})

    ok = 0
    for _ in range(5):
        payload = cloud.get_index()
        payload["root"] = "ab" * 32
        cloud.tamper_forge_index(payload)
        ok += 0 if user.verify(cloud.search(user.trapdoor("糖尿病"), "full"))["ok"] else 1
        cloud.restore_index()
    rows.append({"attack": "伪造索引根", "trials": 5, "detected": ok})

    denied = 0
    for _ in range(5):
        intruder = system.new_user()
        try:
            cloud.search(intruder.trapdoor("糖尿病"))
        except PermissionError:
            denied += 1
    rows.append({"attack": "未授权用户检索", "trials": 5, "detected": denied})
    return rows


# ---------------------------------------------------------------- E5
def experiment_compression(tmp_root: Path) -> list[dict]:
    """同一份索引，对比"逐条 JSON 原样存储"与"差分 + Elias-Fano 编码"。"""
    rows = []
    for n in (4, 8, 12):
        docs = load_corpus(n)
        system = System(tmp_root / f"cmp{n}", Settings(), docs, grant=False)
        payload = system.cloud.get_index()          # 已解压的明文结构
        m = compression.measure(payload)
        rows.append({
            "docs": len(docs),
            "keywords": payload["meta"]["keyword_count"],
            "postings": m["posting_pairs"],
            "raw_kb": round(m["original_bytes"] / 1024, 1),
            "packed_kb": round(m["compressed_bytes"] / 1024, 1),
            "ratio": round((1 - m["ratio"]) * 100, 1),          # 节省百分比
            "posting_raw_b": m["posting_bytes_raw_est"],
            "posting_packed_b": m["posting_bytes_packed"],
            "bits_per_posting": m["bits_per_posting"],
        })
    return rows


# ---------------------------------------------------------------- E6
def experiment_kem(tmp_root: Path) -> list[dict]:
    """按文档封装 DEK：不同授权范围下，命中数 / 可解密数 / 被拒数如何变化。"""
    docs = load_corpus()
    system = System(tmp_root / "kem", Settings(), docs, grant=False)
    owner, cloud = system.owner, system.cloud
    all_ids = list(owner.keyring.deks.keys())
    scopes = [
        ("全部文档", None),
        ("半数文档", all_ids[: len(all_ids) // 2]),
        ("单篇文档", all_ids[:1]),
    ]
    rows = []
    for label, doc_ids in scopes:
        user = system.new_user(name=f"u_{label}")
        receipt = owner.grant(user.address, user.kem_pub, doc_ids)
        hits = decrypted = denied = 0
        for query in QUERIES:
            try:
                res = user.search(query, limit=50)
            except PermissionError:
                continue
            hits += len(res["bundle"]["hits"])
            decrypted += len(res["documents"])
            denied += len(res["denied_docs"])
        rows.append({
            "scope": label,
            "wrapped": receipt.get("wrapped_docs", 0),
            "total_docs": len(all_ids),
            "hits": hits,
            "decrypted": decrypted,
            "denied": denied,
            "deny_rate": round(denied / hits * 100, 1) if hits else 0.0,
        })
    ks = cloud.keyring_stats()
    return {"rows": rows,
            "capsules": ks["capsules"],
            "documents": ks["documents"],
            "users": len(rows)}


# ---------------------------------------------------------------- E7
def experiment_onchain(tmp_root: Path) -> list[dict]:
    """链上验证成本：full 把整份倒排送上链重算（O(n)），proof 只送 O(1) 承诺证明。"""
    docs = load_corpus()
    rows = []
    for mode in ("full", "proof"):
        system = System(tmp_root / f"chain_{mode}", Settings(onchain_mode=mode), docs)
        user, cloud = system.user, system.cloud
        samples, loads, sizes = [], [], []
        for _ in range(3):
            bundle = cloud.search(user.trapdoor("糖尿病"), "full")
            t0 = time.perf_counter()
            res = user.verify(bundle, onchain_mode=mode)
            samples.append((time.perf_counter() - t0) * 1000)
            payload = res["proof"] if mode == "proof" else {
                "entries": bundle["entries"], "hits": bundle["hits"]}
            loads.append(len(json.dumps(payload, ensure_ascii=False).encode("utf-8")))
            sizes.append(len(bundle["entries"]))
            assert res["ok"], f"{mode} 模式校验失败：{res['reasons']}"
        rows.append({
            "mode": "链下证明 + 常数验证" if mode == "proof" else "链上全量重算",
            "entries": round(statistics.mean(sizes), 1),
            "verify_ms": round(statistics.mean(samples), 2),
            "upload_kb": round(statistics.mean(loads) / 1024, 1),
            "chain_work": "O(1)：3 次标量乘" if mode == "proof" else "O(n)：逐条重算列表摘要",
        })
    return rows


# ---------------------------------------------------------------- 输出
def expansion_table(rows):
    lines = ["| 扩展 | 平均命中 | 精确率 P | 召回率 R | F1 | 标签总次数 | 较关闭增加 |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        lines.append(f"| {r['expansion']} | {r['avg_hits']} | {r['precision']} | "
                     f"{r['recall']} | {r['f1']} | {r['tags']} | {r['tags']-rows[0]['tags']} |")
    return "\n".join(lines)


def to_markdown(scale, latency, expansion, security, comp, kem, onchain) -> str:
    lines = [
        "# 实验数据（由 experiments/bench.py 自动生成）",
        "",
        f"- 生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 运行环境：Python {platform.python_version()} / {platform.platform()}",
        f"- 语料：data/corpus 共 {len(list(CORPUS_DIR.glob('*.txt')))} 篇中文医疗+金融文档",
        "",
        "## E1 索引规模与构建开销",
        "",
        "| 文档数 | 关键词条目 | 构建耗时(ms) | 索引落盘(KB) | 索引未压缩(KB) | 明文(KB) | 密文(KB) | 密文膨胀 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in scale:
        lines.append(f"| {r['docs']} | {r['keywords']} | {r['build_ms']} | {r['index_kb']} | "
                     f"{r['index_raw_kb']} | {r['plain_kb']} | {r['cipher_kb']} | {r['expansion']}% |")

    lines += [
        "",
        "## E2 单次查询耗时分解（多次取均值）",
        "",
        "| 陷门生成(ms) | 云端检索+证明(ms) | 验证+上链(ms) | 解密(ms) | 总计(ms) | p95 总计(ms) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in latency:
        lines.append(f"| {r['trapdoor_ms']} | {r['cloud_ms']} | {r['verify_ms']} | "
                     f"{r['decrypt_ms']} | {r['total_ms']} | {r['p95_total']} |")

    lines += [
        "",
        "## E3 AI 关键词扩展的效果（真值 = 明文包含查询词）",
        "",
        expansion_table(expansion),
        "",
        "## E4 结果验证的有效性",
        "",
        "| 攻击类型 | 试验次数 | 检出次数 | 检出率 |",
        "| --- | --- | --- | --- |",
    ]
    for r in security:
        lines.append(f"| {r['attack']} | {r['trials']} | {r['detected']} | "
                     f"{r['detected'] / r['trials'] * 100:.0f}% |")

    lines += [
        "",
        "## E5 索引压缩（差分编码 + Elias-Fano）",
        "",
        "| 文档数 | 关键词条目 | 倒排条目数 | 原始(KB) | 压缩后(KB) | 体积节省 | 倒排原始(B) | 倒排压缩(B) | bit/条 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in comp:
        lines.append(f"| {r['docs']} | {r['keywords']} | {r['postings']} | {r['raw_kb']} | "
                     f"{r['packed_kb']} | {r['ratio']}% | {r['posting_raw_b']} | "
                     f"{r['posting_packed_b']} | {r['bits_per_posting']} |")

    lines += [
        "",
        "## E6 每文档 KEM 细粒度授权",
        "",
        "同一批密文、同一组查询，只改变「授权范围」，观察命中与可解密的比例。",
        "",
        "| 授权范围 | 已封装文档 | 文档总数 | 检索命中 | 成功解密 | 缺少胶囊被拒 | 拒绝率 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in kem["rows"]:
        lines.append(f"| {r['scope']} | {r['wrapped']} | {r['total_docs']} | {r['hits']} | "
                     f"{r['decrypted']} | {r['denied']} | {r['deny_rate']}% |")
    lines.append("")
    lines.append(f"> {kem['users']} 个受限用户共在云端留下 {kem['capsules']} 个胶囊"
                 f"（{kem['documents']} 篇文档）。胶囊数与「授权文档数 × 用户数」成正比，"
                 "与文档总量无关——这就是细粒度授权相对共享密钥的额外存储开销。")

    lines += [
        "",
        "## E7 链上验证成本对比",
        "",
        "| 模式 | 平均倒排条目 | 客户端验证(ms) | 上链负载(KB) | 链上工作量 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in onchain:
        lines.append(f"| {r['mode']} | {r['entries']} | {r['verify_ms']} | "
                     f"{r['upload_kb']} | {r['chain_work']} |")
    lines.append("")
    lines.extend(["", expansion[0]["report"], ""])
    return "\n".join(lines)


def main() -> None:
    tmp_root = Path(tempfile.mkdtemp(prefix="se-bench-"))
    try:
        print("E1 索引规模实验…")
        scale = experiment_scale(tmp_root)
        print("E2 查询耗时实验…")
        latency = experiment_latency(tmp_root)
        print("E3 关键词扩展实验…")
        expansion = experiment_expansion(tmp_root)
        print("E4 安全验证实验…")
        security = experiment_security(tmp_root)
        print("E5 索引压缩实验…")
        comp = experiment_compression(tmp_root)
        print("E6 KEM 粒度实验…")
        kem = experiment_kem(tmp_root)
        print("E7 链上验证成本实验…")
        onchain = experiment_onchain(tmp_root)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    md = to_markdown(scale, latency, expansion, security, comp, kem, onchain)
    out = Path(__file__).resolve().parent.parent / "docs" / "实验数据.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print()
    print(md)
    print(f"已写入 {out}")


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    main()
