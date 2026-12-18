"""数据使用者（Data User）。

职责：
1. 本地做关键词扩展（词典 / 共现语义 / 可选 LLM），生成陷门集合；
2. 只把 HMAC 后的 tag 发给云服务器（原始查询词不出本地）；
3. 收到应答包后做三重校验：
   a) 应答根 == 链上索引承诺的根（防旧索引/伪造索引）；
   b) 每个关键词条目的 Merkle 路径归约到该根，且倒排列表摘要自洽（防改条目）；
   c) 用返回的倒排列表独立重算命中集合，与云声称的结果比对（防漏返回/多返回）；
4. 把验证结论作为交易提交上链，形成不可否认的审计记录；
5. 用 K_file 派生逐文件密钥解密命中密文。
"""

from __future__ import annotations

import base64
from copy import deepcopy

from .expansion.selective import select_terms, fuse_verified
import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from .canon import digest
from .config import KEYS_DIR, Settings
from .crypto.ecdsa import KeyPair
from .crypto.kem import decapsulate
from .crypto.primitives import unseal
from .chain.sim_chain import ChainClient
from .chain.zk import commit_result, proof_size
from .expansion.pipeline import ExpandedTerm, ExpansionPipeline
from .index.inverted_index import epoch_key, keyword_tag
from .index.tokenizer import Tokenizer
from .kem import document_enc_key, document_mac_key
from .keys import UserKeyBundle, file_key
from .protocol import bundle_digest, recompute_hits, verify_entries


class DataUser:
    def __init__(self, keys: UserKeyBundle, cloud, chain=None,
                 settings: Settings | None = None, tokenizer: Tokenizer | None = None,
                 pipeline: ExpansionPipeline | None = None, name: str = "user-01"):
        self.keys = keys
        self.cloud = cloud
        self.settings = settings or Settings()
        self.tokenizer = tokenizer or Tokenizer()
        self.pipeline = pipeline or ExpansionPipeline.default(
            top_k=self.settings.expansion_top_k,
            min_weight=self.settings.expansion_min_weight)
        self.chain = chain
        self.name = name
        self.client = None
        self.address = "0x" + "0" * 40
        # KEM：用户的解封装私钥（只在用户侧），公钥交给拥有者用于封装
        self.kem_priv: str | None = None
        self.kem_pub: str | None = None
        self.denied_docs: List[str] = []      # 命中但未获解密的文档（细粒度授权）

    # ------------------------------------------------------------ 初始化
    # ------------------------------------------------------------ 初始化
    def init_kem(self, path: str | Path | None = None) -> None:
        """生成/载入本用户的 KEM 密钥对（与链上账户密钥分开存放）。"""
        kem_path = Path(path) if path else KEYS_DIR / "user_kem.json"
        if kem_path.exists():
            kem_kp = KeyPair.from_hex(json.loads(kem_path.read_text(encoding="utf-8"))["priv"])
        else:
            kem_kp = KeyPair()
            kem_path.parent.mkdir(parents=True, exist_ok=True)
            kem_path.write_text(json.dumps({"priv": kem_kp.priv_hex, "pub": kem_kp.pub_hex},
                                           ensure_ascii=False), encoding="utf-8")
        self.kem_priv, self.kem_pub = kem_kp.priv_hex, kem_kp.pub_hex

    @classmethod
    def bootstrap(cls, cloud, chain=None, keys_path: str | Path | None = None,
                  signing_key_path: str | Path | None = None,
                  model_path: str | Path | None = None,
                  settings: Settings | None = None, name: str = "user-01",
                  kem_key_path: str | Path | None = None) -> "DataUser":
        keys_path = Path(keys_path) if keys_path else KEYS_DIR / "user_keys.json"
        keys = UserKeyBundle.from_dict(json.loads(keys_path.read_text(encoding="utf-8")))

        key_path = Path(signing_key_path) if signing_key_path else KEYS_DIR / "user_chain.json"
        if key_path.exists():
            kp = KeyPair.from_hex(json.loads(key_path.read_text(encoding="utf-8"))["priv"])
        else:
            kp = KeyPair()
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_text(json.dumps({"priv": kp.priv_hex, "address": kp.address}),
                                encoding="utf-8")

        settings = settings or Settings()
        tokenizer = Tokenizer()
        pipeline = ExpansionPipeline.default(
            model_path=model_path,
            top_k=settings.expansion_top_k,
            min_weight=settings.expansion_min_weight,
            vocabulary=tokenizer.lexicon)

        user = cls(keys, cloud, chain=chain, settings=settings, tokenizer=tokenizer,
                   pipeline=pipeline, name=name)
        user.address = kp.address
        user.init_kem(kem_key_path)
        if chain is not None:
            user.client = ChainClient(chain, kp)
        return user

    # ------------------------------------------------------------ 生成陷门
    def expand_query(self, query: str) -> List[dict]:
        """按"原始词 → 扩展候选集"分组，组内 OR、组间 AND 才不会把结果交集成空。"""
        base = self.tokenizer.terms(query)
        groups: List[dict] = []
        for term in base:
            if self.settings.expansion_enabled:
                cands = self.pipeline.expand([term])
            else:
                cands = [ExpandedTerm(term, 1.0, ["query"])]
            groups.append({"base": term, "candidates": [c.to_dict() for c in cands]})
        return groups

    def trapdoor(self, query: str, mode: str | None = None) -> dict:
        trapdoor, _ = self.trapdoor_with_plan(query, mode)
        return trapdoor

    def index_epoch(self) -> Tuple[int, int]:
        """当前索引代数与版本。优先问链上承诺（可信），退回本地密钥包。"""
        if self.client:
            commit = self.client.index_commit(self.keys.owner_address)
            if commit:
                return int(commit.get("epoch", 0)), int(commit.get("version", 1))
        return self.keys.index_epoch, self.keys.index_version

    def trapdoor_with_plan(self, query: str, mode: str | None = None
                           ) -> Tuple[dict, List[dict]]:
        trapdoor, plan, _, _ = self._prepare(query, mode, None)
        return trapdoor, plan

    def _prepare(self, query, mode, budget):
        mode = mode if mode is not None else self.settings.query_mode
        if not isinstance(mode, str) or mode.upper() not in ("AND", "OR"):
            raise ValueError("检索模式须为 AND 或 OR")
        epoch, version = self.index_epoch()
        key = epoch_key(self.keys.k_idx, epoch)        # 第 epoch 代索引密钥
        groups_plan, available = select_terms(self.expand_query(query), self.pipeline, budget)
        tag_groups: List[List[str]] = []
        plan: List[dict] = []
        flat_tags: List[str] = []
        for group in groups_plan:
            tags: List[str] = []
            for cand in group["candidates"]:
                tag = keyword_tag(key, cand["term"])
                if tag not in tags:
                    tags.append(tag)
                plan.append({**cand, "base": group["base"]})
                if tag not in flat_tags:
                    flat_tags.append(tag)
            tag_groups.append(tags)

        trapdoor = {
            "request_id": "0x" + secrets.token_hex(16),
            "user": self.address,
            "mode": mode.upper(),
            "tags": flat_tags,
            "groups": tag_groups,
            "index_version": version,
            "epoch": epoch,
            "issued_at": round(time.time(), 3),
            "expanded": len(flat_tags) > len(tag_groups),
        }
        return trapdoor, plan, groups_plan, available

    # ------------------------------------------------------------ 验证
    def verify(self, bundle: dict, submit_onchain: bool = True,
               onchain_mode: str | None = None) -> dict:
        """三重校验 + 上链。

        onchain_mode:
          - "full"  链上重算整份倒排列表（O(n)，逻辑直白，适合审计）
          - "proof" 链下生成 Pedersen 承诺 + 打开证明，链上只做 O(1) 验证
        """
        commit = None
        if self.client:
            commit = self.client.index_commit(self.keys.owner_address)

        reasons: List[str] = []
        root = bundle["root"]
        entries = bundle["entries"]
        hits = sorted(bundle["hits"])
        mode = str(bundle.get("mode", "AND")).upper()
        groups = bundle.get("groups")

        if self.client:
            if not commit:
                reasons.append("链上不存在该拥有者的索引承诺")
            elif commit["root"] != root:
                reasons.append("应答索引根与链上承诺不一致（疑似过期/伪造索引）")
        ok_entries, entry_reasons = verify_entries(root, entries)
        reasons.extend(entry_reasons)

        expected = recompute_hits(entries, mode, groups)
        if expected is None:
            completeness = "unchecked"
            reasons.append("应答包未附倒排列表或条目缺失，无法校验结果完整性")
        elif expected != hits:
            completeness = "failed"
            missing = sorted(set(expected) - set(hits))
            extra = sorted(set(hits) - set(expected))
            reasons.append(f"结果集合不一致：漏返回 {missing}，多返回 {extra}")
        else:
            completeness = "passed"

        local_digest = bundle_digest(bundle["request_id"], root, entries, hits, groups)
        if bundle.get("bundle_digest") and bundle["bundle_digest"] != local_digest:
            reasons.append("云服务器给出的应答摘要与本地重算不一致")

        mode_onchain = (onchain_mode or getattr(self.settings, "onchain_mode", "full")).lower()
        proof_payload = None
        receipt = None
        if submit_onchain and self.client and mode_onchain == "proof":
            proof_payload = commit_result(hits, root, bundle["request_id"])
            receipt = self.client.submit_proof(self.keys.owner_address, proof_payload)
        elif submit_onchain and self.client:
            receipt = self.client.verify_result({
                "owner": self.keys.owner_address,
                "request_id": bundle["request_id"],
                "root": root,
                "mode": mode,
                "groups": groups,
                "entries": entries,
                "hits": hits,
                "verifier_digest": local_digest,
            })

        if submit_onchain:
            if not isinstance(receipt, dict) or not receipt:
                reasons.append("缺少智能合约回执")
            elif receipt.get("success") is not True:
                reasons.append("链上交易未成功")
            elif receipt.get("return") is not True:
                reasons.append("智能合约未确认通过")

        return {
            "onchain_mode": mode_onchain,
            "proof": proof_payload,
            "proof_bytes": proof_size(proof_payload) if proof_payload else 0,
            "ok": not reasons,
            "reasons": reasons,
            "local_digest": local_digest,
            "entries_ok": ok_entries,
            "completeness": completeness,
            "chain_receipt": receipt,
            "root": root,
            "chain_root": commit["root"] if commit else None,
        }

    # ------------------------------------------------------------ 解密
    def decrypt(self, bundle: dict, limit: int | None = None) -> List[dict]:
        doc_ids = bundle["hits"][:limit] if limit else bundle["hits"]
        blobs = self.cloud.download(doc_ids) if doc_ids else {}
        out = []
        self.denied_docs = []
        for doc_id in doc_ids:
            blob = base64.b64decode(blobs[doc_id])
            try:
                payload = self._open_document(doc_id, blob)
            except PermissionError:
                # 细粒度授权的正常表现：命中但没被封 DEK，跳过而不报错
                self.denied_docs.append(doc_id)
                continue
            header_bytes, _, text = payload.partition(b"\n")
            header = json.loads(header_bytes.decode("utf-8"))
            out.append({
                "doc_id": doc_id,
                "filename": header.get("name", doc_id),
                "text": text.decode("utf-8"),
                "size": header.get("size", len(text)),
                "kem": bool(header.get("kem")),
                "cipher_bytes": len(blob),
                "cipher_sha256": hashlib.sha256(blob).hexdigest(),
            })
        return out

    def _open_document(self, doc_id: str, blob: bytes) -> bytes:
        """优先走 KEM（细粒度授权），没有 capsule 时回退到共享 K_file 模式。"""
        capsule = None
        try:
            capsule = self.cloud.get_capsule(doc_id, self.address)
        except Exception:
            capsule = None

        if capsule and self.kem_priv:
            dek = decapsulate(capsule, self.kem_priv, aad=doc_id.encode())
            return unseal(document_enc_key(dek), document_mac_key(dek), blob,
                          aad=doc_id.encode())

        if capsule and not self.kem_priv:
            raise PermissionError("该文档使用 KEM 封装，但本用户没有解封装私钥")

        # 没有 capsule：如果是 KEM 文档，说明确实未被授权解这一篇
        try:
            if self.cloud.is_kem_document(doc_id):
                raise PermissionError("未获得该文档的解密授权（缺少 KEM 封装）")
        except PermissionError:
            raise
        except Exception:
            pass
        return unseal(file_key(self.keys.k_file, doc_id), self.keys.k_mac,
                      blob, aad=doc_id.encode())

    # ------------------------------------------------------------ 一步到位
    def search(self, query: str, mode: str | None = None, limit: int | None = None,
               verify_mode: str | None = None, submit_onchain: bool = True,
               onchain_mode: str | None = None, *, budget: int | None = None,
               rerank: bool = False) -> dict:
        t0 = time.time()
        if type(rerank) is not bool:
            raise ValueError("rerank 必须为布尔值")
        trapdoor, plan, groups, available = self._prepare(query, mode, budget)
        t1 = time.time()
        bundle = self.cloud.search(deepcopy(trapdoor), verify_mode or self.settings.verify_mode)
        # Tie the proof to this request before any transaction or file download.
        for field in ("request_id", "mode", "groups", "tags", "index_version"):
            if bundle.get(field) != trapdoor[field]:
                raise ValueError("应答与本次陷门不一致：" + field)
        entry_tags = [e["tag"] for e in bundle["entries"]]
        if len(entry_tags) != len(set(entry_tags)) or set(entry_tags) != set(trapdoor["tags"]):
            raise ValueError("应答条目与查询标签不一致")
        t2 = time.time()
        verification = self.verify(bundle, submit_onchain=submit_onchain,
                                   onchain_mode=onchain_mode)
        t3 = time.time()
        self.denied_docs = []
        order, ranking = [], {}
        if verification["ok"]:
            order = list(bundle["hits"])
            if rerank:
                order, ranking = fuse_verified(bundle, groups)
        ranked = time.time()
        docs = self.decrypt({**bundle, "hits": order}, limit) if order else []
        t4 = time.time()
        return {
            "query": query,
            "trapdoor": trapdoor,
            "plan": plan,
            "selection": {"budget": budget, "available": available, "sent": len(trapdoor["tags"]),
                          "reranked": rerank and verification["ok"]},
            "order": order,
            "ranking": ranking,
            "bundle": bundle,
            "verification": verification,
            "documents": docs,
            "denied_docs": getattr(self, "denied_docs", []),
            "timing": {
                "trapdoor_ms": round((t1 - t0) * 1000, 2),   # 分词 + AI 扩展 + HMAC
                "cloud_ms": round((t2 - t1) * 1000, 2),       # 云端匹配 + 生成证明
                "verify_ms": round((t3 - t2) * 1000, 2),      # 链下三重校验 + 链上交易
                "rank_ms": round((ranked - t3) * 1000, 2),
                "decrypt_ms": round((t4 - ranked) * 1000, 2),
                "total_ms": round((t4 - t0) * 1000, 2),
            },
        }
