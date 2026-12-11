"""密钥管理与派生。

主密钥 MSK 只在数据拥有者手中（离线保存），所有功能密钥由 HKDF 按用途
标签派生，做到"一钥一用"：

    K_file   —— 文件内容加密（再按文档 ID 二次派生逐文件密钥）
    K_mac    —— 密文完整性 MAC
    K_idx    —— 关键词陷门 PRF（HMAC），云服务器无此密钥无法猜测关键词
    K_docid  —— 文档标识假名化
    K_chain  —— 区块链账户私钥种子（DO / DU / CS 各自用不同标签）
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from .crypto.primitives import hkdf


@dataclass
class MasterKey:
    master: bytes
    salt: bytes
    version: int = 1
    meta: dict = field(default_factory=dict)

    @classmethod
    def generate(cls, version: int = 1) -> "MasterKey":
        return cls(master=secrets.token_bytes(32), salt=secrets.token_bytes(16), version=version)

    # ---------------- 子密钥 ----------------
    def derive(self, label: str, length: int = 32) -> bytes:
        return hkdf(self.master, self.salt, b"se-v1/" + label.encode(), length)

    @property
    def k_file(self) -> bytes:
        return self.derive("file")

    @property
    def k_mac(self) -> bytes:
        return self.derive("mac")

    @property
    def k_idx(self) -> bytes:
        return self.derive("index")

    @property
    def k_docid(self) -> bytes:
        return self.derive("docid")

    def chain_seed(self, role: str) -> int:
        """不同角色派生不同链上账户私钥，互不影响。"""
        return int.from_bytes(self.derive("chain/" + role), "big") % (2 ** 256) or 1

    # ---------------- 序列化 ----------------
    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "master": self.master.hex(),
            "salt": self.salt.hex(),
            "meta": self.meta,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "MasterKey":
        return cls(
            master=bytes.fromhex(data["master"]),
            salt=bytes.fromhex(data["salt"]),
            version=int(data.get("version", 1)),
            meta=dict(data.get("meta", {})),
        )

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        try:                                    # 尽量收紧权限（POSIX 生效）
            p.chmod(0o600)
        except Exception:
            pass
        return p

    @classmethod
    def load(cls, path: str | Path) -> "MasterKey":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def file_key(k_file: bytes, doc_id: str) -> bytes:
    """逐文件密钥 = HKDF(K_file, info="se-v1/file:" || docId)，实现密钥隔离。"""
    return hkdf(k_file, b"", b"se-v1/file:" + doc_id.encode(), 32)


@dataclass
class UserKeyBundle:
    """通过安全信道下发给授权用户的检索密钥（共享密钥授权模式）。

    说明：这里下发 K_file/K_mac 意味着"被授权用户可解密所有结果文件"，
    与经典单写者/多读者 SSE 一致。若要细粒度到单文件授权，可改为用用户
    公钥封装每个文件的密钥（KEM），属于本课题的扩展方向。
    """

    k_idx: bytes
    k_docid: bytes
    k_file: bytes
    k_mac: bytes
    index_version: int
    owner_address: str
    owner_name: str = ""
    index_epoch: int = 0

    def to_dict(self) -> dict:
        return {
            "k_idx": self.k_idx.hex(),
            "k_docid": self.k_docid.hex(),
            "k_file": self.k_file.hex(),
            "k_mac": self.k_mac.hex(),
            "index_version": self.index_version,
            "owner_address": self.owner_address,
            "owner_name": self.owner_name,
            "index_epoch": self.index_epoch,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "UserKeyBundle":
        return cls(
            k_idx=bytes.fromhex(data["k_idx"]),
            k_docid=bytes.fromhex(data["k_docid"]),
            k_file=bytes.fromhex(data["k_file"]),
            k_mac=bytes.fromhex(data["k_mac"]),
            index_version=int(data["index_version"]),
            owner_address=data["owner_address"],
            owner_name=data.get("owner_name", ""),
            index_epoch=int(data.get("index_epoch", 0)),
        )
