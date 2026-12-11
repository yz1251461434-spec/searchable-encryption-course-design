"""链下证明、链上常数验证：Pedersen 承诺 + Fiat-Shamir Schnorr 打开证明。

问题出在哪
----------
原来的合约 `verifyResult` 会在链上**重算**整份倒排列表（O(n) 次哈希），
结果越多人越贵——真实以太坊上这就是几十万 gas。课程演示能跑，但不可扩展。

本模块的做法
------------
把"重算"留在链下（数据使用者本地或云侧均可），链上只验一个**常数规模**的
密码学承诺：

    1. 结果集合 hits 规范化为 V = H(sorted(hits)) mod n
    2. 承诺            C = V·G + r·H       （Pedersen，完美隐藏 r）
    3. 打开证明        用 Fiat-Shamir 把 Σ-协议（Schnorr 双基版）非交互化：
                        e  = H(C ‖ R ‖ ctx)
                        s1 = k1 + e·V,  s2 = k2 + e·r
    4. 链上验证        R' = s1·G + s2·H − e·C，检查 H(C‖R'‖ctx) == e
                       —— 3 次标量乘，与 hits 数量**无关**（O(1)）

链上因此得到：提交方确实知道某个 (V, r) 使 C 成立，且 C 与这次 request_id、
索引根绑定。篡改 hits 就必须换 V，而换 V 就打不开原承诺——除非同时给出
新的合法打开，那就暴露了自己的 V。

诚实的边界（论文里必须写清）
----------------------------
这只是"**承诺正确性**"，不是"**计算的正确性**"：它证明 C 里的值和证明者
知道的值一致，但要确认 V 就是倒排列表重算的结果，仍需回到 O(n)——所以
配套的 `challengeResult` 是**乐观验证 + 欺诈证明**：
    - 正常情况下：链上只验 O(1) 的承诺（省 gas）；
    - 争议时：任何人在挑战窗口内提交完整倒排列表，合约重算一次 O(n)，
      不一致则判罚。
这和通用 zk-SNARK（Groth16/PLONK）的差距在于：SNARK 把"重算关系"编成
算术电路，一次性证明且验证 O(1)。纯 Python 做不了 pairing/可信设置，
所以这里如实实现"承诺 + 挑战"，并在 contracts/ 里给出 SNARK 版接口说明。
"""

from __future__ import annotations

import os
from typing import Sequence

from ..canon import digest
from ..crypto.ecdsa import (G, N, hash_to_scalar, point_add, point_decode,
                            point_encode, point_mul)
from ..crypto.merkle import verify_proof  # noqa: F401  （供调用方复用）

# 第二个生成元 H：与 G 无已知离散对数关系（hash-to-curve 的简化做法）
H = point_mul(hash_to_scalar(b"se-pedersen-H-v1"))

SCHEME = "pedersen-secp256k1+schnorr-fiat-shamir"


def _scalar(data: bytes) -> int:
    return int.from_bytes(data, "big") % N


def commit(value: int, blinding: int | None = None) -> tuple[str, int]:
    """返回 (承诺 C 的 64 字节 hex, 盲因子 r)。"""
    r = blinding if blinding is not None else hash_to_scalar(os.urandom(32))
    C = point_add(point_mul(value % N, G), point_mul(r, H))
    if C is None:
        raise ValueError("非法承诺")
    return point_encode(C).hex(), r


def _fs_challenge(commitment_hex: str, R_hex: str, context: bytes) -> int:
    """Fiat-Shamir 挑战：e = H(C ‖ R ‖ ctx) mod n。"""
    import hashlib
    return _scalar(hashlib.sha256(bytes.fromhex(commitment_hex)
                                  + bytes.fromhex(R_hex) + context).digest())


def prove_opening(value: int, blinding: int, commitment_hex: str,
                  context: bytes = b"") -> dict:
    """证明"我知道 (value, blinding) 使 commitment 成立"。"""
    k1 = hash_to_scalar(os.urandom(32))
    k2 = hash_to_scalar(os.urandom(32))
    R = point_add(point_mul(k1, G), point_mul(k2, H))
    R_hex = point_encode(R).hex()

    e = _fs_challenge(commitment_hex, R_hex, context)
    s1 = (k1 + e * (value % N)) % N
    s2 = (k2 + e * blinding) % N
    return {"e": f"{e:064x}", "s1": f"{s1:064x}", "s2": f"{s2:064x}"}


def verify_opening(commitment_hex: str, proof: dict, context: bytes = b"") -> bool:
    """链上验证：只需 3 次标量乘，O(1)。"""
    try:
        C = point_decode(commitment_hex)
        e = int(proof["e"], 16)
        s1 = int(proof["s1"], 16)
        s2 = int(proof["s2"], 16)
        if not (0 <= e < N and 0 <= s1 < N and 0 <= s2 < N):
            return False
        # R' = s1·G + s2·H − e·C
        lhs = point_add(point_mul(s1, G), point_mul(s2, H))
        R = point_add(lhs, point_mul((N - e) % N, C))
        if R is None:
            return False
        expect = _fs_challenge(commitment_hex, point_encode(R).hex(), context)
        return expect == e
    except Exception:
        return False


# ---------------------------------------------------------------- 结果承诺
def _context(request_id: str, root: str, value_digest: str) -> bytes:
    return f"{request_id}|{root}|{value_digest}".encode()


def result_value(hits: Sequence[str]) -> int:
    return _scalar(bytes.fromhex(digest(sorted(hits))))


def commit_result(hits: Sequence[str], root: str, request_id: str,
                  blinding: int | None = None) -> dict:
    """为一次检索结果生成"可上链的常数规模证明包"。"""
    value = result_value(hits)
    commitment, r = commit(value, blinding)
    # 上下文把 request_id、索引根、结果摘要三者绑定在一起：
    # 想改摘要或挪用到别的请求上，证明立刻失效。
    context = _context(request_id, root, digest(sorted(hits)))
    proof = prove_opening(value, r, commitment, context)
    return {
        "scheme": SCHEME,
        "request_id": request_id,
        "root": root,
        "commitment": commitment,
        "value_digest": digest(sorted(hits)),
        "result_count": len(hits),
        "proof": proof,
    }


def verify_result_proof(payload: dict) -> bool:
    """只验证承诺与打开证明本身（不接触倒排列表，O(1)）。"""
    if payload.get("scheme") != SCHEME:
        return False
    context = _context(str(payload.get("request_id", "")), str(payload.get("root", "")),
                       str(payload.get("value_digest", "")))
    return verify_opening(payload.get("commitment", ""), payload.get("proof", {}), context)


def proof_size(payload: dict) -> int:
    """证明包字节数（用于和 O(n) 的重算成本做对比）。"""
    return len(str(payload).encode("utf-8"))


def verify_cost_scalarmuls() -> int:
    """链上验证的标量乘次数（常数，与结果规模无关）。"""
    return 3
