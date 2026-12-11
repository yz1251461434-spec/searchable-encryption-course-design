"""secp256k1 上的 ECDSA（纯 Python），用于给链上交易签名。

课程设计里"可信执行"的前提是交易不可伪造：数据拥有者用私钥签名
commitIndex 交易，云服务器用私钥签名 verifyResult 交易，任何人可用
公钥/地址验证。为了让工程零依赖，这里手写椭圆曲线运算（仿射坐标，
性能足够演示，约几毫秒一次）。

签名格式：r(32 字节) || s(32 字节)，s 归一化到低半区（防签名延展性）。
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional, Tuple

# secp256k1 域参数
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G: Tuple[int, int] = (GX, GY)

Point = Optional[Tuple[int, int]]


def _inv(x: int, mod: int) -> int:
    return pow(x, mod - 2, mod)


def _add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return x3, y3


def _mul(k: int, point: Point = G) -> Point:
    result: Point = None
    addend: Point = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _encode_point(pt: Tuple[int, int]) -> bytes:
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def _z(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def _deterministic_k(priv: int, msg: bytes) -> int:
    """RFC6979 简化版：k 由私钥+消息经 HMAC 派生，避免弱随机数导致私钥泄露。"""
    priv_bytes = priv.to_bytes(32, "big")
    counter = 0
    while True:
        k = int.from_bytes(
            hmac.new(priv_bytes, msg + counter.to_bytes(4, "big"), hashlib.sha256).digest(),
            "big",
        ) % N
        counter += 1
        if 1 <= k < N:
            return k


class KeyPair:
    """一对 secp256k1 密钥；地址 = SHA256(0x01||pubkey) 取前 20 字节。"""

    def __init__(self, priv: Optional[int] = None):
        self.priv = priv if priv is not None else int.from_bytes(os.urandom(32), "big") % (N - 1) + 1
        pub = _mul(self.priv)
        if pub is None:
            raise ValueError("非法私钥")
        self.pub: Tuple[int, int] = pub

    @classmethod
    def from_hex(cls, priv_hex: str) -> "KeyPair":
        return cls(int(priv_hex, 16))

    @property
    def priv_hex(self) -> str:
        return f"{self.priv:064x}"

    @property
    def pub_hex(self) -> str:
        return _encode_point(self.pub).hex()

    @property
    def address(self) -> str:
        return "0x" + hashlib.sha256(b"\x01" + _encode_point(self.pub)).hexdigest()[:40]

    def sign(self, msg: bytes) -> bytes:
        z = _z(msg)
        while True:
            k = _deterministic_k(self.priv, msg)
            r_point = _mul(k)
            if r_point is None:
                continue
            r = r_point[0] % N
            if r == 0:
                continue
            s = (_inv(k, N) * (z + r * self.priv)) % N
            if s == 0:
                continue
            if s > N // 2:                     # 低 s 归一化
                s = N - s
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(pub_hex: str, msg: bytes, sig: bytes) -> bool:
    """用 64 字节公钥（x||y 各 32 字节）验证签名。"""
    if len(sig) != 64 or len(pub_hex) != 128:
        return False
    try:
        x = int(pub_hex[:64], 16)
        y = int(pub_hex[64:], 16)
        if not (0 <= x < P and 0 <= y < P) or (y * y - (x * x * x + B)) % P != 0:
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        w = _inv(s, N)
        z = _z(msg)
        pt = _add(_mul(z * w % N), _mul(r * w % N, (x, y)))
        if pt is None:
            return False
        return pt[0] % N == r
    except Exception:
        return False


def address_of(pub_hex: str) -> str:
    return "0x" + hashlib.sha256(b"\x01" + bytes.fromhex(pub_hex)).hexdigest()[:40]


# ---------------------------------------------------------------- 公共群运算
# KEM 与 Pedersen 承诺需要曲线加法/标量乘，这里把内部实现正式暴露出来，
# 避免其它模块 import 下划线开头的私有函数。
def point_mul(k: int, point: Point = G) -> Point:
    return _mul(k % N, point)


def point_add(p1: Point, p2: Point) -> Point:
    return _add(p1, p2)


def point_encode(pt: Tuple[int, int]) -> bytes:
    return _encode_point(pt)


def point_decode(data: bytes | str) -> Tuple[int, int]:
    """64 字节（x||y）编码解码，并校验点确实在曲线上。"""
    raw = bytes.fromhex(data) if isinstance(data, str) else data
    if len(raw) != 64:
        raise ValueError("公钥必须是 64 字节（x||y）")
    x = int.from_bytes(raw[:32], "big")
    y = int.from_bytes(raw[32:], "big")
    if not (0 <= x < P and 0 <= y < P) or (y * y - (x * x * x + B)) % P != 0:
        raise ValueError("点不在 secp256k1 曲线上")
    return x, y


def hash_to_scalar(data: bytes) -> int:
    """把任意字节映射成 [1, N) 的标量（简化版 hash-to-curve 的标量部分）。"""
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % (N - 1) + 1
