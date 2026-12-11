"""基于 secp256k1 ECDH 的密钥封装机制（KEM，ECIES 构造）。

为什么需要它
------------
原来的授权模式是"把 K_file 分给每个用户"，于是任一被授权用户都能解密
**所有**文档，做不到按文件授权。改成 KEM 后：

    每篇文档一个随机 DEK  →  密文用 DEK 加密
    对每个被授权用户，用其公钥封装 DEK：capsule = ECIES(pk_u, DEK)

云服务器只存 capsule（密文形式），没有用户私钥解不开；用户只能解开
"封给自己"的那些 capsule，于是授权粒度天然落到"文档 × 用户"。

构造（与 SECG SEC-1 ECIES / HPKE 的 DHKEM 思路一致）
------------------------------------------------------
    发送方（拥有者）：临时密钥对 (r, R=rG)
        ss   = r · pk_u                      # ECDH 共享点
        okm  = HKDF(ss, salt=H(R || pk_u), info="se-kem-v1", 64B)
        K_enc, K_mac = okm[:32], okm[32:]
        ct   = AES-CTR(K_enc) + HMAC(K_mac)  # Encrypt-then-MAC，AAD 绑上下文
    capsule = { eph: R, ct }

    接收方（用户）：
        ss' = sk_u · R = r · pk_u = ss       # ECDH 对称性
        重算 okm → 解封，MAC 校验失败即拒绝（防篡改/错配）

即使云服务器拿到全部 capsule，也无法解出 DEK——它缺 sk_u。
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Tuple

from .ecdsa import KeyPair, hash_to_scalar, point_decode, point_encode, point_mul
from .primitives import hkdf, seal, unseal

KEM_VERSION = b"se-kem-v1"
DEK_LEN = 32


def _derive(shared_point, eph_pub: bytes, recipient_pub: bytes) -> Tuple[bytes, bytes]:
    """从 ECDH 共享点派生 (K_enc, K_mac)。

    salt 绑定双方公钥，防止不同会话间密钥复用；info 绑定协议版本。
    """
    ss = point_encode(shared_point)
    salt = hashlib.sha256(eph_pub + recipient_pub).digest()
    okm = hkdf(ss, salt, KEM_VERSION, 64)
    return okm[:32], okm[32:]


def new_dek() -> bytes:
    """为一篇文档生成独立的数据加密密钥。"""
    return secrets.token_bytes(DEK_LEN)


def encapsulate(recipient_pub_hex: str, dek: bytes, aad: bytes = b"") -> dict:
    """把 DEK 封装给某个用户（用其公钥）。返回可公开存放的 capsule。"""
    recipient_pub = point_decode(recipient_pub_hex)
    eph = KeyPair(hash_to_scalar(secrets.token_bytes(32)))       # 一次性临时密钥
    shared = point_mul(eph.priv, recipient_pub)                  # ss = r · pk_u
    if shared is None:
        raise ValueError("非法接收方公钥")
    k_enc, k_mac = _derive(shared, point_encode(eph.pub), point_encode(recipient_pub))
    ct = seal(k_enc, k_mac, dek, aad=aad)
    return {"v": 1, "alg": "ECIES-secp256k1+HKDF-SHA256+AESCTR-HMAC",
            "eph": eph.pub_hex, "ct": ct.hex()}


def decapsulate(capsule: dict, recipient_priv_hex: str, aad: bytes = b"") -> bytes:
    """用接收方私钥解封装，取出 DEK。MAC 校验失败会抛 ValueError。"""
    if not capsule:
        raise ValueError("缺少密钥封装")
    if int(capsule.get("v", 0)) != 1:
        raise ValueError(f"不支持的 KEM 版本：{capsule.get('v')}")
    eph = point_decode(capsule["eph"])
    recipient = KeyPair.from_hex(recipient_priv_hex)
    shared = point_mul(recipient.priv, eph)                      # ss' = sk_u · R
    if shared is None:
        raise ValueError("非法临时公钥")
    k_enc, k_mac = _derive(shared, point_encode(eph), point_encode(recipient.pub))
    return unseal(k_enc, k_mac, bytes.fromhex(capsule["ct"]), aad=aad)


def capsule_fingerprint(capsule: dict) -> str:
    """capsule 的短指纹，用于审计日志/去重（不泄漏 DEK）。"""
    return hashlib.sha256(bytes.fromhex(capsule["eph"]) + bytes.fromhex(capsule["ct"])).hexdigest()[:16]
