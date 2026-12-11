"""端到端演示脚本。

用法（Windows 建议加 -X utf8 避免控制台编码问题）：

    python -X utf8 demo.py                      # 默认查询"糖尿病"
    python -X utf8 demo.py --query "视网膜病变 治疗"
    python -X utf8 demo.py --mode OR --no-expansion
    python -X utf8 demo.py --tamper             # 追加三种篡改检测演示
    python -X utf8 demo.py --keep               # 保留 runtime（版本号自动 +1）
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from se.chain.sim_chain import SimChain
from se.chain.zk import proof_size
from se.cloud import CloudServer
from se.config import CORPUS_DIR, DATA_DIR, KEYS_DIR, RUNTIME_DIR, Settings
from se.index.compression import measure as measure_compression
from se.index.lexicon_mining import load_corpus, mine
from se.owner import DataOwner
from se.user import DataUser


def ensure_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
        except Exception:
            pass


def banner(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def fresh_runtime() -> None:
    for sub in ("cloud", "chain", "keys", "models"):
        shutil.rmtree(RUNTIME_DIR / sub, ignore_errors=True)


def build(settings: Settings) -> dict:
    chain = SimChain(RUNTIME_DIR / "chain" / "chain.json")
    cloud = CloudServer(RUNTIME_DIR / "cloud", chain=chain)
    owner = DataOwner.bootstrap(cloud, chain=chain, settings=settings)
    cloud.owner_address = owner.address

    records = owner.ingest_dir(CORPUS_DIR)
    info = owner.finalize()

    user = DataUser.bootstrap(cloud, chain=chain, model_path=info["expansion_model"],
                              settings=settings)
    grant = owner.grant(user.address, user.kem_pub)
    return {"chain": chain, "cloud": cloud, "owner": owner, "user": user,
            "records": records, "info": info, "grant": grant, "settings": settings}


def show_setup(ctx: dict) -> None:
    info, owner, user = ctx["info"], ctx["owner"], ctx["user"]
    banner("① 系统初始化：三个实体与链上账户")
    print(f"数据拥有者 DO : {owner.address}")
    print(f"数据使用者 DU : {user.address}（链上授权交易 success={ctx['grant']['success']}）")
    print(f"云服务器  CS  : {ctx['cloud'].name}（仅持有密文与加密索引）")
    print(f"区块链        : height={ctx['chain'].height}，合约=SearchIndexVerifier")


def show_ingest(ctx: dict) -> None:
    banner("② 数据拥有者入库：自定义分词 → 逐文件加密 → 构建加密倒排索引")
    total_plain = 0
    for rec in ctx["records"][:3]:
        print(f"  {rec.filename:<34} docId={rec.doc_id} 关键词数={rec.terms}")
    print(f"  …… 共 {len(ctx['records'])} 个文档")
    manifest = ctx["cloud"].manifest()
    total_cipher = sum(v["size"] for v in manifest.values())
    print(f"  明文总字节≈{sum(r.size for r in ctx['records'])}，密文总字节={total_cipher}"
          f"（含 nonce 12B + tag 16B/文件 的封装开销）")
    sample_id = next(iter(manifest))
    blob = ctx["cloud"].get_document(sample_id)
    print(f"  密文样本[{sample_id[:12]}…] = {blob[:24].hex()}…")


def show_index(ctx: dict) -> None:
    info = ctx["info"]
    banner("③ 索引承诺上链（区块链作为可信第三方）")
    print(f"  关键词条目数 = {info['keyword_count']}（含 {ctx['settings'].keyword_padding} 个伪装条目）")
    print(f"  文档数       = {info['doc_count']}")
    print(f"  Merkle 根    = {info['root']}")
    receipt = info["commit_receipt"] or {}
    print(f"  上链回执     = block#{receipt.get('block_height')} tx={str(receipt.get('tx_id'))[:18]}…")
    for ev in receipt.get("events", []):
        print(f"  事件         = {ev['event']} version={ev.get('version')} root={str(ev.get('root'))[:16]}…")


def show_query(ctx: dict, query: str, mode: str, expansion: bool) -> dict:
    user = ctx["user"]
    banner(f"④ 数据使用者检索：“{query}”（模式 {mode}，扩展 {'开' if expansion else '关'}）")

    user.settings.expansion_enabled = expansion
    trapdoor, plan = user.trapdoor_with_plan(query, mode)
    print("  本地关键词扩展（云服务器看不到这一步）：")
    for item in plan:
        print(f"    {item['term']:<10} 权重={item['weight']:<5} 来源={','.join(item['sources'])}"
              f"{'  ← 原词' if item['base'] == item['term'] else ''}")
    print(f"  陷门组数 = {len(trapdoor['groups'])}，陷门 tag 数 = {len(trapdoor['tags'])}")
    print(f"  发送给云的陷门样例 = {trapdoor['tags'][0]}（HMAC 后 16 字节，无法反推关键词）")

    bundle = ctx["cloud"].search(trapdoor, ctx["user"].settings.verify_mode)
    print(f"  云端返回：命中 {len(bundle['hits'])} 篇，附带 {len(bundle['entries'])} 条 Merkle 证明")
    for doc_id in bundle["hits"][:5]:
        print(f"    {doc_id}  score={bundle['scores'].get(doc_id)}")

    verification = user.verify(bundle)
    print(f"  客户端+链上验证：ok={verification['ok']} 完整性={verification['completeness']}"
          f" 原因={verification['reasons'] or '无'}")
    rec = verification["chain_receipt"] or {}
    print(f"  链上验证交易：success={rec.get('success')} block#{rec.get('block_height')}"
          f" event={[e['event'] for e in rec.get('events', [])]}")

    docs = user.decrypt(bundle) if verification["ok"] else []
    print(f"  解密结果（{len(docs)} 篇）：")
    for d in docs[:5]:
        preview = d["text"].replace("\n", " ")[:46]
        print(f"    · {d['filename']}  →  {preview}…")
    return {"bundle": bundle, "verification": verification, "documents": docs,
            "trapdoor": trapdoor, "plan": plan}


def show_tamper(ctx: dict, query: str) -> None:
    cloud, user = ctx["cloud"], ctx["user"]
    banner("⑤ 恶意云检测：三种篡改都会被链上承诺揭穿")

    # A. 截断结果（漏返回）：保证至少少返回一篇，避免命中本来就只有 1 篇时看不出问题
    base = cloud.search(user.trapdoor(query), "full")
    keep = max(0, len(base["hits"]) - 1)
    truncated = CloudServer.tamper_truncate_bundle(base, keep=keep)
    vr = user.verify(truncated)
    print(f"  A 截断结果：{len(base['hits'])} 篇只返回 {keep} 篇 → ok={vr['ok']} 完整性={vr['completeness']}")
    print(f"    原因：{vr['reasons'][0] if vr['reasons'] else '无'}")

    # B. 删改倒排条目但保留原摘要
    victim = base["hits"][0] if base["hits"] else None
    if victim:
        touched = cloud.tamper_drop_posting(victim)
        vr2 = user.verify(cloud.search(user.trapdoor(query), "full"))
        print(f"  B 删倒排条目（影响 {touched} 个条目）→ ok={vr2['ok']}")
        print(f"    原因：{vr2['reasons'][0] if vr2['reasons'] else '无'}")
        cloud.restore_index()

    # C. 伪造索引根
    forged = cloud.get_index()
    forged["root"] = "ab" * 32
    cloud.tamper_forge_index(forged)
    vr3 = user.verify(cloud.search(user.trapdoor(query), "full"))
    print(f"  C 伪造索引根 → ok={vr3['ok']}")
    print(f"    原因：{vr3['reasons'][0] if vr3['reasons'] else '无'}")
    cloud.restore_index()

    stats = cloud.chain.call("stats", {}) if cloud.chain else {}
    print(f"  合约统计：{stats}")




def show_kem(ctx: dict, query: str) -> None:
    banner("⑦ 细粒度授权：每文档 KEM 封装（替代共享 K_file）")
    owner, cloud, user = ctx["owner"], ctx["cloud"], ctx["user"]
    info = ctx["info"]["kem"]
    print(f"  拥有者侧 DEK 数 = {info.get('documents', 0)}（每篇文档一个独立随机密钥，不上云）")
    print(f"  云上 capsule 数 = {cloud.keyring_stats()['capsules']}（密文形态，云解不开）")

    docs = {r.filename: r.doc_id for r in owner.records}
    limited = DataUser.bootstrap(
        cloud, chain=ctx["chain"], keys_path=Path(ctx["info"]["user_keys"]),
        signing_key_path=KEYS_DIR / "user2_chain.json", kem_key_path=KEYS_DIR / "user2_kem.json",
        model_path=ctx["info"]["expansion_model"], settings=ctx["settings"], name="user-02")
    allowed = [docs["doc01_内分泌门诊病历.txt"], docs["doc03_胰岛素用药说明.txt"]]
    receipt = owner.grant(limited.address, limited.kem_pub, doc_ids=allowed)
    print(f"  授权 user-02 仅 {len(allowed)} 篇（链上交易 success={receipt.get('success')}，"
          f"封装 {receipt.get('wrapped_docs')} 份）")

    result = limited.search(query, limit=10, submit_onchain=False)
    print(f"  user-02 命中 {len(result['bundle']['hits'])} 篇，"
          f"成功解密 {len(result['documents'])} 篇，被拒绝 {len(result['denied_docs'])} 篇")
    for d in result["documents"]:
        print(f"    ✓ 可解密：{d['filename']}")
    print(f"    ✗ 其余 {len(result['denied_docs'])} 篇命中但拿不到 DEK——"
          f"即使云把密文给它也解不开")


def show_proof(ctx: dict, query: str) -> None:
    banner("⑧ 链下证明、链上常数验证（O(1) 而非 O(n)）")
    user = ctx["user"]
    full = user.search(query, limit=2, onchain_mode="full")
    proof = user.search(query, limit=2, onchain_mode="proof")
    v_full, v_proof = full["verification"], proof["verification"]
    print(f"  full  路径：链上重算整份倒排列表 → event="
          f"{v_full['chain_receipt']['events'][0]['event']}，"
          f"整轮耗时 {full['timing']['verify_ms']} ms")
    print(f"  proof 路径：Pedersen 承诺 + Schnorr 打开证明 → event="
          f"{v_proof['chain_receipt']['events'][0]['event']}，"
          f"证明包 {v_proof['proof_bytes']} 字节，整轮耗时 {proof['timing']['verify_ms']} ms")
    print(f"  链上验证成本 = 3 次标量乘（与命中数量无关）；"
          f"本机纯 Python 实现偏慢，换成 libsecp256k1 后在毫秒以下")

    bundle = v_proof["proof"] and proof["bundle"]
    receipt = user.client.challenge_result(
        bundle["request_id"], bundle["entries"], bundle["hits"],
        bundle["mode"], bundle["groups"])
    print(f"  欺诈挑战（诚实结果）：{receipt['events'][0]['event']}，fraud={receipt['return']}")


def show_forward_secure(ctx: dict, query: str) -> None:
    banner("⑨ 前向安全：索引更新后历史陷门失效")
    owner, cloud, user = ctx["owner"], ctx["cloud"], ctx["user"]
    old = user.trapdoor(query)
    print(f"  更新前陷门：epoch={old['epoch']}，命中 {len(cloud.search(old)['hits'])} 篇")

    target = "doc01_内分泌门诊病历.txt"
    text = (CORPUS_DIR / target).read_text(encoding="utf-8") + "\n复诊：血糖控制达标，继续门冬胰岛素治疗。"
    info = owner.update_document(target, text,
                                 model_path=RUNTIME_DIR / "models" / "cooccurrence.json",
                                 user_keys_path=RUNTIME_DIR / "keys" / "user_keys.json")
    print(f"  更新 {target} → 索引代数 epoch={info['epoch']}，version={info['version']}，"
          f"新根={info['root'][:16]}…")
    try:
        cloud.search(old)
        print("  ✗ 旧陷门仍然可用（异常）")
    except PermissionError as exc:
        print(f"  ✓ 重放旧陷门被云拒绝：{str(exc)[:52]}…")

    fresh = user.search(query, limit=3)
    print(f"  新陷门：epoch={fresh['trapdoor']['epoch']}，命中 {len(fresh['bundle']['hits'])} 篇，"
          f"验证 ok={fresh['verification']['ok']}")
    print(f"  更新内容已生效：{'是' if any('复诊' in d['text'] for d in fresh['documents']) else '否'}")


def show_compression_and_lexicon(ctx: dict) -> None:
    banner("⑩ 索引压缩与词典自动挖掘")
    stats = measure_compression(ctx["owner"].index.to_payload())
    sizes = ctx["cloud"].index_sizes
    print(f"  云端索引落盘：{sizes['raw']} → {sizes['stored']} 字节"
          f"（{sizes['stored'] / max(1, sizes['raw']):.1%}，含 leaf 推导省略）")
    print(f"  倒排层：{stats['posting_bytes_raw_est']} → {stats['posting_bytes_packed']} 字节，"
          f"平均 {stats['bits_per_posting']} bit/条（差分 + Elias-Fano）")

    from se.index.tokenizer import Tokenizer
    cands = mine(load_corpus([CORPUS_DIR]), min_freq=2, top_k=12,
                 existing=set(Tokenizer().lexicon))
    print(f"  词典挖掘（频次 + 互信息 + 左右熵）新增候选 {len(cands)} 个："
          f"{'、'.join(c.word for c in cands[:8])}…")

def show_chain(ctx: dict) -> None:
    chain = ctx["chain"]
    banner("⑥ 账本完整性")
    print(f"  区块高度 = {chain.height}，交易数 = {len(chain.txs)}")
    print(f"  校验结果 = {chain.verify_chain()}")


def main() -> None:
    ensure_utf8()
    parser = argparse.ArgumentParser(description="AI 辅助关键词扩展的可搜索加密系统演示")
    parser.add_argument("--query", default="糖尿病", help="检索关键词")
    parser.add_argument("--mode", default="AND", choices=["AND", "OR"], help="组间逻辑")
    parser.add_argument("--no-expansion", action="store_true", help="关闭关键词扩展")
    parser.add_argument("--verify-mode", default="full", choices=["full", "digest"],
                        help="full=返回倒排列表可查完整性；digest=只返回摘要")
    parser.add_argument("--tamper", action="store_true", help="演示恶意云篡改检测")
    parser.add_argument("--no-ext", action="store_true",
                        help="跳过扩展能力演示（KEM/证明/前向安全/压缩）")
    parser.add_argument("--keep", action="store_true", help="保留 runtime 目录")
    args = parser.parse_args()

    if not args.keep:
        fresh_runtime()

    settings = Settings(expansion_enabled=not args.no_expansion,
                        query_mode=args.mode, verify_mode=args.verify_mode)
    if args.keep:                              # 续跑时必须提升索引版本
        path = RUNTIME_DIR / "chain" / "chain.json"
        if path.exists():
            prev = json.loads(path.read_text(encoding="utf-8"))["state"]["indexes"]
            if prev:
                settings.index_version = max(v["version"] for v in prev.values()) + 1

    ctx = build(settings)
    show_setup(ctx)
    show_ingest(ctx)
    show_index(ctx)
    result = show_query(ctx, args.query, args.mode, not args.no_expansion)

    if args.tamper:
        show_tamper(ctx, args.query)
    if not args.no_ext:
        show_kem(ctx, args.query)
        show_proof(ctx, args.query)
        show_forward_secure(ctx, args.query)
        show_compression_and_lexicon(ctx)
    show_chain(ctx)

    banner("结束")
    print(f"  本次查询命中并解密 {len(result['documents'])} 篇文档；"
          f"运行产物在 {RUNTIME_DIR}")


if __name__ == "__main__":
    main()
