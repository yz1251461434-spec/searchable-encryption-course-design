"""每文档密钥环（Doc Keyring）：细粒度授权的落地实现。

三份数据，分别放在三方手里
--------------------------
1. `deks`      docId → DEK(32B)        —— 只在拥有者本地，从不上云
2. `capsules`  docId → user → capsule  —— 上云，云可以存但解不开
3. 链上授权表  (owner, user) → bool    —— 粗粒度开关，决定"能不能查"

授权 = 把 DEK 用该用户公钥封装一份 capsule（按需、可只给部分文档）；
撤销 = 删掉该用户的 capsule（+ 链上撤销），已发出去的旧 capsule 无法
再从他手里收回，这一点在 docs 里作为局限写明。

与"共享 K_file"相比的关键差别：被授权的 A 用户拿不到 B 文档的 DEK，
即使云服务器配合、即使 A 直接去下载 B 的密文，也解不开。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List

from .crypto.kem import decapsulate, encapsulate, new_dek
from .crypto.primitives import hkdf


def document_mac_key(dek: bytes) -> bytes:
    """由 DEK 派生该文档的 MAC 子密钥（一钥一用，避免加密/MAC 共用同一密钥）。"""
    return hkdf(dek, b"", b"se-v1/doc-mac", 32)


def document_enc_key(dek: bytes) -> bytes:
    """由 DEK 派生正文加密子密钥。"""
    return hkdf(dek, b"", b"se-v1/doc-enc", 32)


@dataclass
class DocKeyring:
    deks: Dict[str, str] = field(default_factory=dict)                  # 拥有者本地
    capsules: Dict[str, Dict[str, dict]] = field(default_factory=dict)  # 可上云

    # ---------------- 文档密钥 ----------------
    def create(self, doc_id: str) -> bytes:
        dek = new_dek()
        self.deks[doc_id] = dek.hex()
        return dek

    def dek(self, doc_id: str) -> bytes | None:
        raw = self.deks.get(doc_id)
        return bytes.fromhex(raw) if raw else None

    def drop(self, doc_id: str) -> None:
        self.deks.pop(doc_id, None)
        self.capsules.pop(doc_id, None)

    # ---------------- 封装 / 解封装 ----------------
    def wrap(self, user_address: str, user_pub_hex: str,
             doc_ids: Iterable[str] | None = None) -> int:
        """为指定用户封装 DEK。doc_ids 为 None 表示当前全部文档。"""
        targets: List[str] = list(doc_ids) if doc_ids is not None else list(self.deks)
        count = 0
        for doc_id in targets:
            dek = self.dek(doc_id)
            if dek is None:
                raise KeyError(f"没有文档 {doc_id} 的 DEK，无法封装")
            self.capsules.setdefault(doc_id, {})[user_address] = encapsulate(
                user_pub_hex, dek, aad=doc_id.encode())
            count += 1
        return count

    def unwrap(self, doc_id: str, user_address: str, user_priv_hex: str) -> bytes | None:
        capsule = self.capsule(doc_id, user_address)
        if capsule is None:
            return None
        return decapsulate(capsule, user_priv_hex, aad=doc_id.encode())

    def capsule(self, doc_id: str, user_address: str) -> dict | None:
        return self.capsules.get(doc_id, {}).get(user_address)

    def revoke(self, user_address: str, doc_ids: Iterable[str] | None = None) -> int:
        """撤销：删除该用户的 capsule（云上同步删除）。返回删除条数。"""
        targets = list(doc_ids) if doc_ids is not None else list(self.capsules)
        removed = 0
        for doc_id in targets:
            entries = self.capsules.get(doc_id)
            if entries and user_address in entries:
                entries.pop(user_address)
                removed += 1
                if not entries:
                    self.capsules.pop(doc_id, None)
        return removed

    # ---------------- 上云视图 ----------------
    def public_bundle(self) -> dict:
        """只含 capsule，绝不含 DEK——这是可以安全放在不可信云上的形态。"""
        return {"v": 1, "capsules": self.capsules}

    def stats(self) -> dict:
        per_user: Dict[str, int] = {}
        for entries in self.capsules.values():
            for user in entries:
                per_user[user] = per_user.get(user, 0) + 1
        return {"documents": len(self.deks), "capsules": sum(len(e) for e in self.capsules.values()),
                "per_user": per_user}

    # ---------------- 序列化 ----------------
    def to_dict(self) -> dict:
        return {"deks": self.deks, "capsules": self.capsules}

    @classmethod
    def from_dict(cls, data: dict) -> "DocKeyring":
        return cls(deks=dict(data.get("deks", {})),
                   capsules=dict(data.get("capsules", {})))

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            p.chmod(0o600)
        except Exception:
            pass
        return p

    @classmethod
    def load(cls, path: str | Path) -> "DocKeyring":
        p = Path(path)
        if not p.exists():
            return cls()
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))
