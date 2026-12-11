"""从现有 Python 实现导出密码学测试向量，供 JS 侧逐字节对拍。

为什么需要这个文件
------------------
把客户端搬到浏览器时，最大的风险是"JS 版算出来的东西看着对、其实
和 Python 版差一个字节"——那样旧密文解不开、旧索引查不到、旧胶囊
验不过，而且这种错在 UI 上完全看不出来（只会显示"解密失败"）。

所以先固定一组输入，让 Python 产出权威答案（vectors.json），JS 复
现后逐字符断言。只要这组向量绿了，两套实现就是可互换的。

    python -X utf8 cloudflare/test/gen_vectors.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from se.crypto import kem as kem_mod                          # noqa: E402
from se.crypto.ecdsa import KeyPair, hash_to_scalar           # noqa: E402
import se.crypto.primitives as prim                           # noqa: E402
from se.index.inverted_index import (                         # noqa: E402
    doc_pseudonym,
    epoch_key,
    keyword_tag,
)

OUT = Path(__file__).resolve().parent / "vectors.json"

# ---------------------------------------------------------------- 固定输入
PRIV_HEX = "0" * 31 + "1"                          # 私钥 = 1，公钥就是生成元，最好核对
K_IDX = bytes(range(32))                           # 索引密钥 K_idx
K_DOCID = bytes(range(32, 64))                     # 文档假名密钥
NONCE = bytes(range(12))                           # CTR nonce
AAD = b"doc-1"
DEK = bytes(reversed(range(32)))
PLAINTEXT = "糖尿病患者的门诊随访记录：血糖 7.2 mmol/L，继续二甲双胍治疗。".encode()
EPH_SEED = bytes([0x5A] * 32)                      # 固定临时私钥种子 → capsule 可复现


def main() -> int:
    cp = KeyPair.from_hex(PRIV_HEX)

    # 1) 椭圆曲线：私钥 → 公钥/地址
    curve = {
        "priv": PRIV_HEX,
        "pub": cp.pub_hex,
        "address": cp.address,
        "hash_to_scalar_of_deadbeef": f"{hash_to_scalar(bytes.fromhex('deadbeef')):064x}",
    }

    # 2) HKDF / HMAC
    kdf = {
        "key": bytes(range(32)).hex(),
        "salt": "",
        "info": "se-v1/doc-enc",
        "len": 32,
        "okm": prim.hkdf(bytes(range(32)), b"", b"se-v1/doc-enc", 32).hex(),
    }
    mac = {
        "key": bytes(range(32)).hex(),
        "msg": "kw:糖尿病",
        "out": prim.hmac_sha256(bytes(range(32)), "kw:糖尿病".encode()).hex(),
    }

    # 3) 前向安全密钥链：K_0..K_3
    chain = [{"epoch": e, "key": epoch_key(K_IDX, e).hex()} for e in range(4)]

    # 4) 索引 tag（含中文与 epoch 绑定）
    tags = [
        {"term": t, "epoch": e, "tag": keyword_tag(K_IDX, t, e)}
        for t in ("糖尿病", "血糖", "糖尿病肾病", "aml")
        for e in (0, 3)
    ]
    docid = {"name": "doc01_内分泌门诊病历.txt",
             "pseudo": doc_pseudonym(K_DOCID, "doc01_内分泌门诊病历.txt")}

    # 5) Encrypt-then-MAC（固定 nonce 后必须逐字节相同）
    real_random = prim.random_bytes
    prim.random_bytes = lambda n: NONCE[:n]                     # noqa: ARG005
    try:
        blob = prim.seal(DEK, bytes(range(32)), PLAINTEXT, aad=AAD)
    finally:
        prim.random_bytes = real_random
    sealer = {
        "enc_key": DEK.hex(),
        "mac_key": bytes(range(32)).hex(),
        "nonce": NONCE.hex(),
        "aad": AAD.hex(),
        "plaintext": PLAINTEXT.hex(),
        "blob": blob.hex(),
    }

    # 6) ECIES 胶囊（固定临时私钥种子 → 可复现）
    with patch.object(kem_mod.secrets, "token_bytes", lambda n: EPH_SEED[:n]):
        capsule = kem_mod.encapsulate(cp.pub_hex, DEK, aad=AAD)
    kem = {
        "recipient_pub": cp.pub_hex,
        "recipient_priv": PRIV_HEX,
        "eph_seed": EPH_SEED.hex(),
        "aad": AAD.hex(),
        "dek": DEK.hex(),
        "capsule": capsule,
    }

    data = {
        "_note": "由 gen_vectors.py 从 Python 实现导出；JS 侧 parity.mjs 逐项断言。",
        "curve": curve,
        "hkdf": kdf,
        "hmac": mac,
        "kdf_chain": chain,
        "tags": tags,
        "docid": docid,
        "seal": sealer,
        "kem": kem,
    }
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已写出 {OUT}  ({OUT.stat().st_size} B)")
    print(f"  公钥   {curve['pub'][:32]}…")
    print(f"  地址   {curve['address']}")
    print(f"  tag   糖尿病(epoch0) = {tags[0]['tag']}")
    print(f"  胶囊   eph={capsule['eph'][:32]}… ct={len(capsule['ct']) // 2}B")
    print(f"  密文   {len(blob)}B")
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
