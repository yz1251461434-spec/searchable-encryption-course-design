"""加密倒排索引（Encrypted Inverted Index）。

结构
----
    tag   = HMAC-SHA256(K_idx, "kw:" || 归一化关键词)[:16]      ← 关键词陷门
    docId = HMAC-SHA256(K_docid, "doc:" || 文件名)[:16]          ← 文档假名
    entry = { tag : { docId : 词频 tf } }
    leaf  = tag(16B) || df(4B) || H(倒排列表)(32B)               ← Merkle 叶子
    root  = Merkle(所有 leaf)                                    ← 上链承诺

云服务器只看到 HMAC 之后的 tag 与假名 docId，既不能反推关键词，也不能
把文档 ID 对应回真实文件名。列表摘要 H(倒排列表) 绑定 (tag, [(docId, tf)])
的规范编码，因此云服务器无法在不改变 root 的前提下增删条目。

索引本身按 root 的 Merkle 树组织，每个条目附带 Merkle 路径，使查询结果
可以被数据使用者/智能合约验证（见 se/chain）。
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Sequence, Tuple

from ..canon import dumps
from ..crypto.merkle import MerkleTree, verify_proof
from ..crypto.primitives import hkdf


# ---------------------------------------------------------------- 基本函数
def epoch_key(k_idx: bytes, epoch: int) -> bytes:
    """前向安全的索引密钥链：K_0 = K_idx，K_{t+1} = HKDF(K_t, "fs/next")。

    单向性保证：拿到 K_t 推不出 K_{t-1}（HKDF 是单向的），所以索引更新到
    第 t 代后，用第 t-1 代密钥生成的旧陷门再也算不出当前 tag；同时拥有者
    可以**丢弃**旧代密钥，即使日后被攻破也解不出历史陷门（前向安全）。
    """
    if epoch <= 0:
        return k_idx
    key = k_idx
    for _ in range(int(epoch)):
        key = hkdf(key, b"", b"se-v1/fs/next", 32)
    return key


def keyword_tag(k_idx: bytes, term: str, epoch: int = 0) -> str:
    """关键词陷门标签。epoch > 0 时使用该代密钥（前向安全模式）。"""
    key = epoch_key(k_idx, epoch) if epoch else k_idx
    return hmac.new(key, ("kw:" + term).encode("utf-8"), hashlib.sha256).digest()[:16].hex()


def doc_pseudonym(k_docid: bytes, name: str) -> str:
    return hmac.new(k_docid, ("doc:" + name).encode("utf-8"), hashlib.sha256).digest()[:16].hex()


def posting_list_hash(tag: str, docs: Dict[str, int]) -> str:
    payload = [[d, docs[d]] for d in sorted(docs)]
    return hashlib.sha256(bytes.fromhex(tag) + dumps(payload).encode()).hexdigest()


def leaf_payload(tag: str, df: int, list_hash: str) -> bytes:
    return bytes.fromhex(tag) + struct.pack(">I", df) + bytes.fromhex(list_hash)


# ---------------------------------------------------------------- 索引
@dataclass
class EncryptedInvertedIndex:
    k_idx: bytes
    version: int = 1
    epoch: int = 0                      # 前向安全代数（0 表示未启用）
    entries: Dict[str, dict] = field(default_factory=dict)
    root: str = ""
    meta: dict = field(default_factory=dict)

    # ---------------- 构建 ----------------
    def add_document(self, doc_id: str, term_freq: Dict[str, int]) -> None:
        if not term_freq:
            return
        for term, tf in term_freq.items():
            tag = keyword_tag(self.k_idx, term)
            entry = self.entries.setdefault(tag, {"docs": {}})
            entry["docs"][doc_id] = entry["docs"].get(doc_id, 0) + int(tf)

    def add_decoys(self, count: int) -> None:
        """插入随机伪装条目：只影响索引规模，任何真实查询都命中不到。"""
        for _ in range(count):
            tag = secrets.token_hex(16)
            docs = {secrets.token_hex(16): 1 for _ in range(1 + secrets.randbelow(3))}
            self.entries[tag] = {"docs": docs}

    def finalize(self) -> dict:
        tags = sorted(self.entries)
        leaves: List[bytes] = []
        for tag in tags:
            docs = self.entries[tag]["docs"]
            df = len(docs)
            lh = posting_list_hash(tag, docs)
            self.entries[tag]["df"] = df
            self.entries[tag]["list_hash"] = lh
            self.entries[tag]["leaf"] = leaf_payload(tag, df, lh).hex()
            leaves.append(bytes.fromhex(self.entries[tag]["leaf"]))
        tree = MerkleTree(leaves)
        self.root = tree.root_hex
        self.meta = {
            "root": self.root,
            "leaf_count": tree.size,
            "keyword_count": len(tags),
            "doc_count": len({d for e in self.entries.values() for d in e["docs"]}),
            "version": self.version,
            "epoch": self.epoch,
        }
        return self.to_payload()

    # ---------------- 序列化 ----------------
    def to_payload(self, compress: bool = False) -> dict:
        base = {
            "version": self.version,
            "epoch": self.epoch,
            "root": self.root,
            "entries": self.entries,
            "leaf_order": sorted(self.entries),
            "meta": self.meta,
        }
        if compress:
            from .compression import compress_payload
            return compress_payload(base)
        return base

    @classmethod
    def from_payload(cls, payload: dict, k_idx: bytes = b"") -> "EncryptedInvertedIndex":
        if payload.get("compressed"):                     # 落盘前压过，读时还原
            from .compression import decompress_payload
            payload = decompress_payload(payload)
        idx = cls(k_idx=k_idx, version=int(payload.get("version", 1)),
                  epoch=int(payload.get("epoch", 0)))
        idx.entries = payload["entries"]
        idx.root = payload["root"]
        idx.meta = payload.get("meta", {})
        return idx

    # ---------------- 查询 ----------------
    def lookup(self, tags: Iterable[str]) -> Dict[str, Dict[str, int]]:
        out: Dict[str, Dict[str, int]] = {}
        for tag in tags:
            entry = self.entries.get(tag)
            if entry is not None:
                out[tag] = entry["docs"]
        return out

    def match(self, tags: Sequence[str], mode: str = "AND") -> List[str]:
        return self.match_groups([list(tags)], mode)

    def match_groups(self, groups: Sequence[Sequence[str]], mode: str = "AND") -> List[str]:
        """组内 OR、组间 AND/OR 的匹配语义。

        每个 group 对应一个原始查询词及其扩展词集合：
        - 组内做并集（同义词/近义词互为补充，扩展才能提升召回）；
        - 组间默认做交集（多个原始词需同时满足），也可切到 OR。
        """
        mode = mode.upper()
        if mode not in ("AND", "OR"):
            raise ValueError("mode 只能是 AND 或 OR")
        group_sets = []
        for group in groups:
            s: set = set()
            for tag in group:
                entry = self.entries.get(tag)
                if entry is not None:
                    s |= set(entry["docs"])
            group_sets.append(s)
        if not group_sets:
            return []
        hits = group_sets[0]
        for s in group_sets[1:]:
            hits = hits & s if mode == "AND" else hits | s
        return sorted(hits)

    # ---------------- 证明 ----------------
    def merkle_proof(self, tag: str) -> List[Tuple[str, str]]:
        order = sorted(self.entries)
        if tag not in self.entries:
            raise KeyError(tag)
        tree = MerkleTree([bytes.fromhex(self.entries[t]["leaf"]) for t in order])
        return tree.proof(order.index(tag))

    def proof_bundle(self, groups: Sequence[Sequence[str]], mode: str = "AND") -> dict:
        """构造可验证的应答包：命中集合 + 每条目的摘要与 Merkle 路径。

        groups 为"原始查询词的陷门组"，组内 OR、组间按 mode 组合。
        """
        tags: List[str] = []
        for group in groups:
            for tag in group:
                if tag not in tags:
                    tags.append(tag)
        raw_hits = self.match_groups(groups, mode)
        entries = []
        scores: Dict[str, float] = {}
        for tag in tags:
            entry = self.entries.get(tag)
            if entry is None:
                entries.append({"tag": tag, "present": False})
                continue
            entries.append({
                "tag": tag,
                "present": True,
                "df": entry["df"],
                "list_hash": entry["list_hash"],
                "leaf": entry["leaf"],
                "proof": [[sib, side] for sib, side in self.merkle_proof(tag)],
                "docs": {d: entry["docs"][d] for d in sorted(entry["docs"])},
            })
            for d, tf in entry["docs"].items():          # 粗排序：命中词数 + 词频
                scores[d] = scores.get(d, 0.0) + 1.0 + math.log1p(tf)
        hits = sorted(raw_hits, key=lambda d: (-scores.get(d, 0.0), d))
        return {"root": self.root, "version": self.version, "hits": hits,
                "entries": entries, "mode": mode,
                "groups": [list(g) for g in groups],
                "scores": {d: round(scores.get(d, 0.0), 4) for d in hits}}


def verify_entry(root: str, entry: dict) -> bool:
    """验证单个条目的 Merkle 路径 + 倒排列表摘要。"""
    if not entry.get("present"):
        return True
    try:
        leaf = bytes.fromhex(entry["leaf"])
        if leaf != leaf_payload(entry["tag"], int(entry["df"]), entry["list_hash"]):
            return False
        if posting_list_hash(entry["tag"], {d: int(tf) for d, tf in entry["docs"].items()}) != entry["list_hash"]:
            return False
        return verify_proof(root, leaf, [(s, side) for s, side in entry["proof"]])
    except Exception:
        return False
