"""云服务器（不可信）：只持有密文文档、加密倒排索引与链上只读权限。

它能做的：
- 保存/返回密文；
- 用陷门在加密索引上做匹配（AND / OR）；
- 返回命中密文 + 可验证的应答包（每条关键词条目附 Merkle 路径）。

它做不到（也是安全目标）：
- 从 tag 反推关键词（HMAC 需要 K_idx）；
- 从 docId 反推文件名；
- 解密文档内容；
- 篡改结果而不被发现（Merkle 根在链上，验证见 se/protocol.py）。

为了演示"恶意云"，额外提供 tamper_* 方法，模拟删改倒排记录或截断结果。
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import time
from pathlib import Path
from typing import Dict, List

from .canon import digest
from .config import CLOUD_DIR
from .index.inverted_index import EncryptedInvertedIndex


class CloudServer:
    def __init__(self, root_dir: str | Path = CLOUD_DIR, chain=None,
                 owner_address: str | None = None, name: str = "cloud-01",
                 compress: bool = True):
        self.root = Path(root_dir)
        self.blob_dir = self.root / "blobs"
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "index.json"
        self.backup_path = self.root / "index.json.bak"
        self.chain = chain
        self.owner_address = owner_address
        self.name = name
        self.compress = compress
        self.stats = {"queries": 0, "docs_returned": 0, "denied": 0, "index_bytes": 0}
        self.index_sizes = {"raw": 0, "stored": 0}

    # ------------------------------------------------------------ 存储
    def put_index(self, payload: dict, compress: bool | None = None) -> None:
        """写入索引。compressed 只影响落盘形态，云端读回时自动解压。"""
        do_compress = self.compress if compress is None else compress
        raw = json.dumps(payload, ensure_ascii=False)
        if do_compress:
            from .index.compression import compress_payload
            stored = json.dumps(compress_payload(payload), ensure_ascii=False)
        else:
            stored = raw
        self.index_sizes = {"raw": len(raw.encode("utf-8")),
                            "stored": len(stored.encode("utf-8"))}
        self.stats["index_bytes"] = self.index_sizes["stored"]
        self.index_path.write_text(stored, encoding="utf-8")
        self.backup_path.write_text(stored, encoding="utf-8")

    def get_index(self) -> dict:
        if not self.index_path.exists():
            raise FileNotFoundError("云服务器上还没有索引，请先由数据拥有者上传")
        payload = json.loads(self.index_path.read_text(encoding="utf-8"))
        if payload.get("compressed"):                     # 透明解压
            from .index.compression import decompress_payload
            payload = decompress_payload(payload)
        return payload

    def load_index(self) -> EncryptedInvertedIndex:
        return EncryptedInvertedIndex.from_payload(self.get_index())

    def restore_index(self) -> None:
        if self.backup_path.exists():
            shutil.copyfile(self.backup_path, self.index_path)

    def put_document(self, doc_id: str, blob: bytes, size: int | None = None,
                     kem: bool = False) -> None:
        (self.blob_dir / f"{doc_id}.bin").write_bytes(blob)
        manifest = self.manifest()
        manifest[doc_id] = {"size": size if size is not None else len(blob),
                            "stored_at": time.time(), "kem": bool(kem)}
        (self.root / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False), encoding="utf-8")

    def is_kem_document(self, doc_id: str) -> bool:
        """该文档是否使用每文档 DEK（需要 capsule 才能解）。"""
        return bool(self.manifest().get(doc_id, {}).get("kem", False))

    def get_document(self, doc_id: str) -> bytes:
        p = self.blob_dir / f"{doc_id}.bin"
        if not p.exists():
            raise FileNotFoundError(f"文档 {doc_id} 不存在")
        return p.read_bytes()

    def manifest(self) -> Dict[str, dict]:
        p = self.root / "manifest.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    # ------------------------------------------------------------ 密钥环（KEM）
    # 云只存放"文档 × 用户"的 capsule。它是密文形态的 DEK，云没有用户私钥，
    # 因此解不开；用户也只能解开被封给自己的那些。
    def put_keyring(self, bundle: dict) -> None:
        p = self.root / "keyring.json"
        p.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

    def get_keyring(self) -> dict:
        p = self.root / "keyring.json"
        if not p.exists():
            return {"v": 1, "capsules": {}}
        return json.loads(p.read_text(encoding="utf-8"))

    def get_capsule(self, doc_id: str, user: str) -> dict | None:
        return self.get_keyring().get("capsules", {}).get(doc_id, {}).get(user)

    def drop_capsule(self, doc_id: str, user: str) -> bool:
        bundle = self.get_keyring()
        entries = bundle.get("capsules", {}).get(doc_id)
        if not entries or user not in entries:
            return False
        entries.pop(user)
        if not entries:
            bundle["capsules"].pop(doc_id, None)
        self.put_keyring(bundle)
        return True

    def revoke_user(self, user: str) -> int:
        """撤销某用户在所有文档上的解密能力（删除其 capsule）。"""
        bundle = self.get_keyring()
        removed = 0
        for doc_id in list(bundle.get("capsules", {})):
            if bundle["capsules"][doc_id].pop(user, None) is not None:
                removed += 1
            if not bundle["capsules"][doc_id]:
                bundle["capsules"].pop(doc_id)
        self.put_keyring(bundle)
        return removed

    def keyring_stats(self) -> dict:
        bundle = self.get_keyring()
        per_user: Dict[str, int] = {}
        for entries in bundle.get("capsules", {}).values():
            for user in entries:
                per_user[user] = per_user.get(user, 0) + 1
        return {"documents": len(bundle.get("capsules", {})),
                "capsules": sum(len(e) for e in bundle.get("capsules", {}).values()),
                "per_user": per_user}

    # ------------------------------------------------------------ 检索
    def search(self, trapdoor: dict, verify_mode: str = "full") -> dict:
        index = self.load_index()
        # 前向安全：陷门必须与当前索引同代，否则是历史陷门的重放
        idx_epoch = int(getattr(index, "epoch", 0))
        tp_epoch = int(trapdoor.get("epoch", 0))
        if idx_epoch and tp_epoch != idx_epoch:
            self.stats["denied"] += 1
            raise PermissionError(
                f"陷门已过期（前向安全）：陷门基于第 {tp_epoch} 代索引，"
                f"当前为第 {idx_epoch} 代，请用最新索引重新生成")
        tags = list(trapdoor.get("tags", []))
        groups = [list(g) for g in trapdoor.get("groups", [])] or ([tags] if tags else [])
        mode = str(trapdoor.get("mode", "AND")).upper()
        user = trapdoor.get("user", "")

        # 访问控制：链上授权表是唯一可信来源
        if self.chain is not None and self.owner_address and user:
            allowed = False
            try:
                allowed = bool(self.chain.call("hasAccess",
                                               {"owner": self.owner_address, "user": user}))
            except Exception:
                allowed = False
            if not allowed:
                self.stats["denied"] += 1
                raise PermissionError(f"用户 {user} 未在链上获得访问授权")

        bundle = index.proof_bundle(groups, mode)
        if verify_mode == "digest":           # 只返回摘要，不返回倒排列表
            for entry in bundle["entries"]:
                entry.pop("docs", None)
                entry["present"] = bool(entry.get("present"))

        self.stats["queries"] += 1
        self.stats["docs_returned"] += len(bundle["hits"])
        return {
            "request_id": trapdoor["request_id"],
            "owner": self.owner_address,
            "server": self.name,
            "served_at": round(time.time(), 3),
            "mode": mode,
            "tags": tags,
            "groups": bundle["groups"],
            "root": bundle["root"],
            "index_version": bundle["version"],
            "hits": bundle["hits"],
            "scores": bundle.get("scores", {}),
            "entries": bundle["entries"],
            "verify_mode": verify_mode,
            "bundle_digest": digest({
                "request_id": trapdoor["request_id"],
                "root": bundle["root"],
                "entries": bundle["entries"],
                "hits": sorted(bundle["hits"]),
                "groups": bundle["groups"],
            }),
        }

    def download(self, doc_ids: List[str]) -> Dict[str, str]:
        """返回 base64 密文（真实系统走 HTTPS 直接下发二进制）。"""
        return {d: base64.b64encode(self.get_document(d)).decode() for d in doc_ids}

    # ------------------------------------------------------------ 恶意行为模拟
    def tamper_drop_posting(self, doc_id: str) -> int:
        """从所有倒排列表中悄悄删掉某文档（但不更新摘要）——会被列表摘要抓到。"""
        payload = self.get_index()
        touched = 0
        for entry in payload["entries"].values():
            if doc_id in entry["docs"]:
                del entry["docs"][doc_id]
                touched += 1
        self.index_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return touched

    def tamper_forge_index(self, other_payload: dict) -> None:
        """整体替换成伪造索引（根与链上承诺不符）。"""
        self.index_path.write_text(json.dumps(other_payload, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def tamper_truncate_bundle(bundle: dict, keep: int = 1) -> dict:
        """截断返回结果（经典"不完备结果"攻击，Merkle 路径本身看不出问题）。"""
        bundle = json.loads(json.dumps(bundle))
        bundle["hits"] = bundle["hits"][:keep]
        return bundle
