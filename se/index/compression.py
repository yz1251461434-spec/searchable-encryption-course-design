"""倒排索引压缩：文档号稠密化 + 差分编码 + Elias-Fano。

为什么原来的索引压不动
----------------------
关键词 tag 与文档 docId 都是 HMAC 输出（16 字节伪随机），相邻文档号之间
没有"差很小"的性质，直接 varint 反而变大。业界（Lucene、PISA）的做法是先把
文档映射成**稠密递增的文档号 0..N-1**，再对排好序的文档号序列做压缩。

本模块做三件事
--------------
1. `docno` 表：docId(16B hex) ↔ 0..N-1，只存一遍（省掉 N×16 字节的重复）；
2. 差分 + varint：把"递增序列"变成"小差值序列"，绝大多数差值落在 1 字节内；
3. Elias-Fano：对 d-gap 序列做准最优编码，空间 ≈ n·(2 + log2(U/n)) 位，
   U 为文档号上界、n 为表长——比定长 128 位/条 低一到两个数量级。

三者都作用在"倒排列表"这一层，关键词 tag、Merkle 叶子、根承诺完全不变，
所以压缩是**纯存储优化**：解压后能还原出字节级一致的 payload（有测试保证）。
"""

from __future__ import annotations

import base64
import math
from typing import Dict, Iterable, List, Sequence, Tuple

from .inverted_index import leaf_payload


# ---------------------------------------------------------------- 基础编码
def varint_encode(n: int) -> bytes:
    """LEB128：7 位一组，最高位为续位标记。"""
    if n < 0:
        raise ValueError("varint 只编码非负整数")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_decode(data: bytes, pos: int = 0) -> Tuple[int, int]:
    """返回 (值, 新的读取位置)。"""
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("varint 数据被截断")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def delta_encode(sorted_ints: Sequence[int]) -> List[int]:
    """差分：把递增序列变成小差值序列（首元素原样保留）。"""
    out, prev = [], 0
    for value in sorted_ints:
        out.append(value - prev)
        prev = value
    return out


def delta_decode(deltas: Iterable[int]) -> List[int]:
    out, prev = [], 0
    for d in deltas:
        prev += d
        out.append(prev)
    return out


def varint_pack(sorted_ints: Sequence[int]) -> bytes:
    """差分 + varint：最简单的一档，用来和 Elias-Fano 做对照。"""
    return b"".join(varint_encode(d) for d in delta_encode(sorted_ints))


def varint_unpack(data: bytes) -> List[int]:
    deltas, pos = [], 0
    while pos < len(data):
        value, pos = varint_decode(data, pos)
        deltas.append(value)
    return delta_decode(deltas)


# ---------------------------------------------------------------- Elias-Fano
class _BitWriter:
    def __init__(self) -> None:
        self.bits: List[int] = []

    def write_bit(self, bit: int) -> None:
        self.bits.append(1 if bit else 0)

    def write_unary(self, value: int) -> None:
        """value 个 0 后跟 1（Elias-Fano 的高位一元编码）。"""
        self.bits.extend([0] * value)
        self.bits.append(1)

    def to_bytes(self) -> bytes:
        out = bytearray((len(self.bits) + 7) // 8)
        for i, bit in enumerate(self.bits):
            if bit:
                out[i >> 3] |= 1 << (7 - (i & 7))
        return bytes(out)


class _BitReader:
    def __init__(self, data: bytes, length: int) -> None:
        self.data = data
        self.length = length
        self.pos = 0

    def read_bit(self) -> int:
        if self.pos >= self.length:
            raise ValueError("Elias-Fano 数据被截断")
        byte = self.data[self.pos >> 3]
        bit = (byte >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return bit

    def read_unary(self) -> int:
        count = 0
        while True:
            bit = self.read_bit()
            if bit:
                return count
            count += 1


def ef_params(values: Sequence[int]) -> Tuple[int, int]:
    """返回 (低位宽度 L, 上界 U)。L = floor(log2(U/n))，使高位个数可控。"""
    n = len(values)
    if n == 0:
        return 0, 0
    universe = max(values[-1] + 1, n)
    low_bits = max(0, int(math.floor(math.log2(universe / n)))) if n else 0
    return min(low_bits, 32), universe


def elias_fano_encode(values: Sequence[int]) -> bytes:
    """对**严格递增**的非负整数序列做 Elias-Fano 编码。

    结构：n(4B) || U(4B) || L(1B) || lowLen(4B) || highBits(4B) || 低位流 || 高位一元流
    头部显式给出两段的位长，解码时不必反推——手写编码最容易在这里出错。
    """
    values = list(values)
    if any(values[i] >= values[i + 1] for i in range(len(values) - 1)):
        raise ValueError("Elias-Fano 要求严格递增序列")
    n = len(values)
    low_bits, universe = ef_params(values)
    header = (n.to_bytes(4, "big") + universe.to_bytes(4, "big")
              + bytes([low_bits]))

    low_writer = _BitWriter()
    high_writer = _BitWriter()
    prev_high = 0
    mask = (1 << low_bits) - 1 if low_bits else 0
    for value in values:
        if low_bits:
            low = value & mask
            for i in range(low_bits - 1, -1, -1):        # 定长低位，MSB 优先
                low_writer.write_bit((low >> i) & 1)
        high = value >> low_bits
        high_writer.write_unary(high - prev_high)         # 一元编码"增量"
        prev_high = high

    low_bytes = low_writer.to_bytes()
    high_bytes = high_writer.to_bytes()
    return (header + len(low_bytes).to_bytes(4, "big")
            + len(high_writer.bits).to_bytes(4, "big") + low_bytes + high_bytes)


def elias_fano_decode(blob: bytes) -> List[int]:
    if len(blob) < 17:
        raise ValueError("Elias-Fano 数据过短")
    n = int.from_bytes(blob[0:4], "big")
    universe = int.from_bytes(blob[4:8], "big")
    low_bits = blob[8]
    low_len = int.from_bytes(blob[9:13], "big")
    high_bits_len = int.from_bytes(blob[13:17], "big")
    low_bytes = blob[17:17 + low_len]
    high_bytes = blob[17 + low_len:17 + low_len + (high_bits_len + 7) // 8]

    low_reader = _BitReader(low_bytes, n * low_bits)
    high_reader = _BitReader(high_bytes, len(high_bytes) * 8)

    out: List[int] = []
    prev_high = 0
    for _ in range(n):
        low = 0
        for _ in range(low_bits):
            low = (low << 1) | low_reader.read_bit()
        prev_high += high_reader.read_unary()
        value = (prev_high << low_bits) | low
        out.append(value)
    if out and out[-1] >= universe:
        raise ValueError("Elias-Fano 数据损坏（越界）")
    return out


# ---------------------------------------------------------------- 倒排列表
def build_docno_map(doc_ids: Iterable[str]) -> Dict[str, int]:
    """docId → 稠密文档号（按字典序，保证可复现）。"""
    return {doc_id: i for i, doc_id in enumerate(sorted(set(doc_ids)))}


SCHEME_VARINT = 0
SCHEME_EF = 1


def pack_posting(docs: Dict[str, int], docno: Dict[str, int]) -> str:
    """把 {docId: tf} 压成一串 base64：

         scheme(1B) || varint(条数) || 文档号段 || varint(tf) 序列

    文档号段两档实现，谁小用谁（短列表用 EF 反而亏，因为头部有 17 字节）：
        scheme=0  差分 + varint
        scheme=1  Elias-Fano

    文档号升序，与 tf 一一对应。
    """
    items = sorted(((docno[d], int(tf)) for d, tf in docs.items()), key=lambda x: x[0])
    numbers = [d for d, _ in items]
    tfs = [tf for _, tf in items]
    head = varint_encode(len(numbers))
    tail = b"".join(varint_encode(t) for t in tfs)
    if not numbers:
        body = bytes([SCHEME_VARINT]) + head + tail
        return base64.b64encode(body).decode()

    plain = varint_pack(numbers)
    ef = elias_fano_encode(numbers)
    scheme, seg = (SCHEME_EF, ef) if len(ef) < len(plain) else (SCHEME_VARINT, plain)
    body = bytes([scheme]) + head + seg + tail
    return base64.b64encode(body).decode()


def unpack_posting(packed: str, docno_rev: Sequence[str]) -> Dict[str, int]:
    body = base64.b64decode(packed)
    scheme, _ = body[0], None
    count, pos = varint_decode(body, 1)
    numbers: List[int] = []
    if count:
        if scheme == SCHEME_EF:
            low_len = int.from_bytes(body[pos + 9:pos + 13], "big")
            high_bits_len = int.from_bytes(body[pos + 13:pos + 17], "big")
            ef_len = 17 + low_len + (high_bits_len + 7) // 8
            numbers = elias_fano_decode(body[pos:pos + ef_len])
            pos += ef_len
        else:
            start = pos
            deltas = []
            for _ in range(count):
                value, pos = varint_decode(body, pos)
                deltas.append(value)
            numbers = delta_decode(deltas)

    tfs: List[int] = []
    for _ in range(count):
        tf, pos = varint_decode(body, pos)
        tfs.append(tf)
    return {docno_rev[num]: tf for num, tf in zip(numbers, tfs)}


# ---------------------------------------------------------------- 整索引压缩
def compress_payload(payload: dict) -> dict:
    """把 payload 里的每个 entry["docs"] 换成压缩串，并附加 docno 表。

    还原后与原始 payload 字节级一致（见 tests/test_compression.py）。
    """
    all_docs = sorted({d for e in payload["entries"].values() for d in e.get("docs", {})})
    docno = build_docno_map(all_docs)
    entries = {}
    for tag, entry in payload["entries"].items():
        # leaf = tag(16B) || df(4B) || list_hash(32B)，完全可由这三个字段推导，
        # 存它纯属冗余（每条 96 hex ≈ 100 字节），落盘时删掉、读回时重算。
        new_entry = {k: v for k, v in entry.items() if k not in ("docs", "leaf")}
        if "docs" in entry:
            new_entry["postings"] = pack_posting(entry["docs"], docno)
        entries[tag] = new_entry
    return {**{k: v for k, v in payload.items() if k != "entries"},
            "entries": entries,
            "docno": docno,
            "compressed": True,
            "compression": {"scheme": "delta+elias-fano", "doc_count": len(all_docs)}}


def decompress_payload(payload: dict) -> dict:
    if not payload.get("compressed"):
        return payload
    docno: Dict[str, int] = payload.get("docno", {})
    docno_rev = [""] * len(docno)
    for doc_id, num in docno.items():
        docno_rev[num] = doc_id
    entries = {}
    for tag, entry in payload["entries"].items():
        new_entry = {k: v for k, v in entry.items() if k != "postings"}
        if "postings" in entry:
            new_entry["docs"] = unpack_posting(entry["postings"], docno_rev)
        if "leaf" not in new_entry and "df" in new_entry and "list_hash" in new_entry:
            new_entry["leaf"] = leaf_payload(tag, int(new_entry["df"]),
                                             new_entry["list_hash"]).hex()
        entries[tag] = new_entry
    out = {k: v for k, v in payload.items() if k not in ("entries", "docno", "compressed", "compression")}
    out["entries"] = entries
    return out


def measure(payload: dict) -> dict:
    """对比"原始 JSON 表示"与"压缩后 JSON 表示"的体积，用于实验表。"""
    import json

    original = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    packed = compress_payload(payload)
    packed_bytes = len(json.dumps(packed, ensure_ascii=False).encode("utf-8"))

    postings_raw = sum(len(e.get("docs", {})) for e in payload["entries"].values())
    postings_packed = 0
    docno_map = payload.get("docno") or build_docno_map(
        {d for e in payload["entries"].values() for d in e.get("docs", {})})
    for entry in payload["entries"].values():
        if entry.get("docs"):
            postings_packed += len(base64.b64decode(pack_posting(entry["docs"], docno_map)))
    return {
        "original_bytes": original,
        "compressed_bytes": packed_bytes,
        "ratio": round(packed_bytes / original, 4) if original else 0,
        "posting_pairs": postings_raw,
        "posting_bytes_raw_est": postings_raw * 20,      # 16B docId + 4B tf 的朴素估计
        "posting_bytes_packed": postings_packed,
        "bits_per_posting": round(postings_packed * 8 / postings_raw, 2) if postings_raw else 0,
    }
