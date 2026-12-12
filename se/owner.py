"""数据拥有者（Data Owner）。

职责：
1. 生成主密钥并派生功能密钥；
2. 逐文件分词 → 加密正文 → 加密倒排索引；
3. 把密文与索引上传到云服务器；
4. 把索引 Merkle 根、版本号、规模统计提交上链（可信承诺）；
5. 在链上给数据使用者授权，并通过"安全信道"下发检索密钥与扩展模型。

注意：明文的映射表（docId → 文件名）只保存在拥有者本地，从不上传。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

from .canon import digest
from .config import KEYS_DIR, RUNTIME_DIR, Settings
from .crypto.ecdsa import KeyPair
from .crypto.primitives import seal
from .chain.sim_chain import ChainClient
from .index.inverted_index import EncryptedInvertedIndex, doc_pseudonym, epoch_key
from .index.tokenizer import Tokenizer
from .kem import DocKeyring, document_enc_key, document_mac_key
from .keys import MasterKey, UserKeyBundle, file_key


@dataclass
class DocRecord:
    doc_id: str
    filename: str
    size: int
    terms: int


class DataOwner:
    def __init__(self, cloud, master: MasterKey, chain=None, settings: Settings | None = None,
                 tokenizer: Tokenizer | None = None, name: str = "owner",
                 keys_dir: str | Path | None = None):
        self.cloud = cloud
        self.master = master
        self.settings = settings or Settings()
        self.tokenizer = tokenizer or Tokenizer()
        self.name = name
        self.keys_dir = Path(keys_dir) if keys_dir else KEYS_DIR
        self.chain = chain
        self.client = ChainClient(chain, KeyPair(master.chain_seed("owner"))) if chain else None
        self.address = self.client.address if self.client else "0x" + "0" * 40
        # 前向安全：索引使用第 epoch 代密钥（epoch=0 时就是 K_idx 本身）
        self.epoch = 0
        self.index = EncryptedInvertedIndex(epoch_key(self.master.k_idx, self.epoch),
                                            version=self.settings.index_version, epoch=self.epoch)
        self.records: List[DocRecord] = []
        self._texts: List[str] = []
        self._docs_text: Dict[str, str] = {}
        self._tf: Dict[str, Dict[str, int]] = {}      # docId → 词频（重建索引用）
        self.manifest: Dict[str, str] = {}
        self.finalized = False

        # KEM 细粒度授权：每文档一个 DEK，按用户公钥封装
        self.keyring = DocKeyring()
        self.kem_scopes: Dict[str, set[str] | None] = {}
        self.kem_users: Dict[str, str] = {}           # 地址 → KEM 公钥
        self.use_kem = bool(getattr(self.settings, "kem_enabled", True))

    # ------------------------------------------------------------ 初始化
    @classmethod
    def bootstrap(cls, cloud, chain=None, settings: Settings | None = None,
                  key_path: str | Path | None = None, name: str = "owner") -> "DataOwner":
        path = Path(key_path) if key_path else KEYS_DIR / "master.json"
        master = MasterKey.load(path) if path.exists() else MasterKey.generate()
        master.save(path)
        return cls(cloud, master, chain=chain, settings=settings, name=name)

    # ------------------------------------------------------------ 入库
    def ingest_file(self, path: str | Path) -> DocRecord:
        path = Path(path)
        text = path.read_text(encoding="utf-8")
        return self.ingest_text(path.name, text)

    def ingest_text(self, filename: str, text: str) -> DocRecord:
        if self.finalized:
            raise RuntimeError("索引已定稿并上链，如需追加请提升版本号后重建")
        doc_id = doc_pseudonym(self.master.k_docid, filename)
        tf = self.tokenizer.term_freq(text)
        header = json.dumps({"name": filename, "size": len(text.encode("utf-8")),
                             "ingested_at": round(time.time(), 3), "kem": self.use_kem},
                            ensure_ascii=False)
        payload = header.encode("utf-8") + b"\n" + text.encode("utf-8")

        if self.use_kem:
            # 每文档独立 DEK：文档之间密钥隔离，撤销/授权可以做到单篇粒度
            dek = self.keyring.create(doc_id)
            blob = seal(document_enc_key(dek), document_mac_key(dek),
                        payload, aad=doc_id.encode())
        else:                                   # 旧模式：共享 K_file 二次派生
            blob = seal(file_key(self.master.k_file, doc_id), self.master.k_mac,
                        payload, aad=doc_id.encode())

        self.cloud.put_document(doc_id, blob, kem=self.use_kem)
        self.index.add_document(doc_id, tf)
        self._texts.append(text)
        self._docs_text[doc_id] = text
        self._tf[doc_id] = tf
        self.manifest[doc_id] = filename
        rec = DocRecord(doc_id=doc_id, filename=filename,
                        size=len(payload), terms=len(tf))
        self.records.append(rec)
        return rec

    def ingest_dir(self, directory: str | Path) -> List[DocRecord]:
        files = sorted(p for p in Path(directory).iterdir() if p.is_file() and p.suffix == ".txt")
        return [self.ingest_file(p) for p in files]

    # ------------------------------------------------------------ 定稿
    def finalize(self, model_path: str | Path | None = None,
                 user_keys_path: str | Path | None = None,
                 manifest_path: str | Path | None = None) -> dict:
        if not self.records:
            raise RuntimeError("没有可入库的文档")
        if self.settings.keyword_padding and not self.index.meta:
            self.index.add_decoys(self.settings.keyword_padding)
        payload = self.index.finalize()
        self.cloud.put_index(payload)
        self.finalized = True

        receipt = None
        if self.client:
            receipt = self.client.commit_index(
                self.address, payload["root"], self.index.version,
                self.index.meta["doc_count"], self.index.meta["keyword_count"],
                epoch=self.epoch)

        model_path = Path(model_path) if model_path else RUNTIME_DIR / "models" / "cooccurrence.json"
        from .expansion.embedding import CooccurrenceExpander
        model = CooccurrenceExpander.build_model(self._texts, self.tokenizer)
        CooccurrenceExpander(model).save(model_path)

        private_manifest = Path(manifest_path) if manifest_path else RUNTIME_DIR / "keys" / "owner_manifest.json"
        private_manifest.parent.mkdir(parents=True, exist_ok=True)
        private_manifest.write_text(json.dumps(self.manifest, ensure_ascii=False, indent=2),
                                    encoding="utf-8")

        keys_path = Path(user_keys_path) if user_keys_path else KEYS_DIR / "user_keys.json"
        bundle = UserKeyBundle(
            k_idx=self.master.k_idx, k_docid=self.master.k_docid,
            k_file=self.master.k_file, k_mac=self.master.k_mac,
            index_version=self.index.version, owner_address=self.address,
            owner_name=self.name, index_epoch=self.epoch,
        )
        keys_path.parent.mkdir(parents=True, exist_ok=True)
        keys_path.write_text(json.dumps(bundle.to_dict(), ensure_ascii=False, indent=2),
                            encoding="utf-8")

        # ---- KEM：把所有已登记用户的 DEK 封装好，上传 capsule，DEK 留在本地 ----
        kem_info = {"enabled": self.use_kem, "documents": 0, "capsules": 0, "per_user": {}}
        if self.use_kem:
            # Rebuild only current grants. An explicit set stays bounded after updates.
            self.keyring.capsules.clear()
            for address, pub in self.kem_users.items():
                scope = self.kem_scopes.get(address)
                targets = None if scope is None else sorted(scope.intersection(self.keyring.deks))
                if targets is None or targets:
                    self.keyring.wrap(address, pub, targets)
            self.cloud.put_keyring(self.keyring.public_bundle())
            ring_path = self.keys_dir / "owner_keyring.json"
            self.keyring.save(ring_path)
            kem_info = {**self.keyring.stats(), "enabled": True, "keyring": str(ring_path)}

        return {
            "root": payload["root"],
            "version": self.index.version,
            "epoch": self.epoch,
            "doc_count": self.index.meta["doc_count"],
            "keyword_count": self.index.meta["keyword_count"],
            "leaf_count": self.index.meta["leaf_count"],
            "index_digest": digest(payload),
            "commit_receipt": receipt,
            "expansion_model": str(model_path),
            "user_keys": str(keys_path),
            "owner_address": self.address,
            "kem": kem_info,
            "docs": [r.__dict__ for r in self.records],
        }

    # ------------------------------------------------------------ 更新（前向安全）
    def _rebuild_index(self) -> None:
        """按当前 epoch 密钥重建索引：所有 tag 换成新一代，旧陷门随即失效。"""
        key = epoch_key(self.master.k_idx, self.epoch)
        idx = EncryptedInvertedIndex(key, version=self.index.version, epoch=self.epoch)
        for doc_id, tf in self._tf.items():
            idx.add_document(doc_id, tf)
        self.index = idx

    def update_document(self, filename: str, text: str,
                        model_path: str | Path | None = None,
                        user_keys_path: str | Path | None = None) -> dict:
        """更新一篇文档：换新 DEK、重加密、索引密钥演进到下一代并重新上链。

        关键安全收益：更新前发出的任何陷门在新一代索引上都会因 tag 不匹配
        而失效（云服务器会直接拒绝过期陷门），因此**旧陷门无法重放**得到
        更新后的结果；同时旧代密钥被丢弃，历史陷门也无从复原。
        """
        doc_id = doc_pseudonym(self.master.k_docid, filename)
        if doc_id not in self._tf:
            raise KeyError(f"文档不存在：{filename}")

        tf = self.tokenizer.term_freq(text)
        header = json.dumps({"name": filename, "size": len(text.encode("utf-8")),
                             "ingested_at": round(time.time(), 3), "kem": self.use_kem,
                             "updated": True}, ensure_ascii=False)
        payload = header.encode("utf-8") + b"\n" + text.encode("utf-8")
        if self.use_kem:
            dek = self.keyring.create(doc_id)                 # 换密钥，旧 capsule 作废
            blob = seal(document_enc_key(dek), document_mac_key(dek), payload,
                        aad=doc_id.encode())
        else:
            blob = seal(file_key(self.master.k_file, doc_id), self.master.k_mac,
                        payload, aad=doc_id.encode())

        self.cloud.put_document(doc_id, blob, kem=self.use_kem)
        self._tf[doc_id] = tf
        self._docs_text[doc_id] = text
        for i, rec in enumerate(self.records):
            if rec.doc_id == doc_id:
                self.records[i] = DocRecord(doc_id=doc_id, filename=filename,
                                            size=len(payload), terms=len(tf))
        self._texts = list(self._docs_text.values())

        self.epoch += 1                     # ← 前向安全：密钥代数 +1
        self.index.version += 1             # ← 版本号必须递增，链上才接受新承诺
        self._rebuild_index()
        self.finalized = False
        info = self.finalize(model_path=model_path, user_keys_path=user_keys_path)
        info["updated"] = filename
        return info

    # ------------------------------------------------------------ 删除
    def delete_document(self, filename: str,
                        model_path: str | Path | None = None,
                        user_keys_path: str | Path | None = None) -> dict:
        """删除一篇文档：密文、DEK、胶囊一并移除，并换代重建索引。

        换代（epoch += 1）是必要的：删除后索引内容变了，若沿用旧代密钥，
        历史陷门仍能在新索引上匹配到"曾经存在"的结构；换代让旧陷门彻底失效。
        """
        doc_id = doc_pseudonym(self.master.k_docid, filename)
        if doc_id not in self._tf:
            raise KeyError(f"文档不存在：{filename}")

        self._tf.pop(doc_id, None)
        self._docs_text.pop(doc_id, None)
        self.records = [r for r in self.records if r.doc_id != doc_id]
        self._texts = list(self._docs_text.values())
        self.keyring.drop(doc_id)
        for scope in self.kem_scopes.values():
            if scope is not None:
                scope.discard(doc_id)
        try:
            self.cloud.delete_document(doc_id)
        except (AttributeError, FileNotFoundError):
            pass
        self.epoch += 1
        self.index.version += 1

        if not self._tf:                      # 全删光了：不必再建空索引
            self.cloud.put_keyring(self.keyring.public_bundle())
            return {"deleted": filename, "epoch": self.epoch, "empty": True}

        self._rebuild_index()
        self.finalized = False
        info = self.finalize(model_path=model_path, user_keys_path=user_keys_path)
        info["deleted"] = filename
        return info

    # ------------------------------------------------------------ 授权
    def grant(self, user_address: str, kem_pub: str | None = None,
              doc_ids: List[str] | None = None) -> dict:
        """授权：链上登记 + （可选）按文档封装 DEK。

        kem_pub 给出时启用细粒度模式：只把 doc_ids 这些文档的 DEK 封给该用户；
        doc_ids=None 表示当前全部文档。不传 kem_pub 则为旧的"共享密钥"模式。
        """
        if self.use_kem and not kem_pub:
            raise ValueError("KEM 模式下授权必须提供用户的 KEM 公钥（user.kem_pub）")

        wrapped = 0
        if kem_pub:
            if doc_ids is not None and (not doc_ids or not set(doc_ids) <= self.keyring.deks.keys()):
                raise ValueError("授权范围必须包含有效文档")
            self.kem_scopes[user_address] = None if doc_ids is None else set(doc_ids)
            self.keyring.revoke(user_address)
            self.kem_users[user_address] = kem_pub
            if self.keyring.deks:                       # 索引已建：立即封装
                targets = doc_ids if doc_ids is not None else list(self.keyring.deks)
                wrapped = self.keyring.wrap(user_address, kem_pub, targets)
                self.cloud.put_keyring(self.keyring.public_bundle())
                self.keyring.save(self.keys_dir / "owner_keyring.json")

        receipt = {"success": True, "events": [{"event": "AccessGranted(offchain)"}]}
        if self.client:
            receipt = self.client.grant_access(self.address, user_address)
        if kem_pub:
            receipt = {**receipt, "wrapped_docs": wrapped,
                       "scope": "all" if doc_ids is None else "subset"}
        return receipt

    def revoke(self, user_address: str, doc_ids: List[str] | None = None) -> dict:
        """撤销：删掉该用户的 capsule（云上同步）+ 链上撤权。

        注意局限：已下发的旧 capsule 无法收回，只能靠"换 DEK 重加密"补救，
        所以真正撤销需要 rotate_document_key() 配合（见 docs/扩展设计.md）。
        """
        removed = self.keyring.revoke(user_address, doc_ids)
        if removed:
            self.cloud.put_keyring(self.keyring.public_bundle())
            self.keyring.save(self.keys_dir / "owner_keyring.json")
        self.kem_users.pop(user_address, None)
        self.kem_scopes.pop(user_address, None)

        receipt = {"success": True, "events": []}
        if self.client:
            receipt = self.client.revoke_access(self.address, user_address)
        return {**receipt, "capsules_removed": removed}

    def rotate_document_key(self, doc_id: str) -> bytes:
        """换文档密钥：撤销某人后用它把历史 capsule 全部作废（需要重新封装给保留用户）。"""
        dek = self.keyring.create(doc_id)               # 新 DEK，旧 capsule 全部失效
        self.keyring.capsules[doc_id] = {}
        for address, pub in self.kem_users.items():
            scope = self.kem_scopes.get(address)
            if scope is None or doc_id in scope:
                self.keyring.wrap(address, pub, [doc_id])
        self.cloud.put_keyring(self.keyring.public_bundle())
        self.keyring.save(self.keys_dir / "owner_keyring.json")
        return dek
