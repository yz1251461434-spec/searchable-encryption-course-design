// ECIES 密钥封装（KEM）——对齐 se/crypto/kem.py。
//
// 每篇文档一个 DEK，用被授权者的公钥封装一份 capsule；云只存 capsule，
// 没有 sk_u 就解不开，于是授权粒度落到"文档 × 用户"。

import { concat, hexToBytes, bytesToHex } from "./bytes.js";
import { pointDecode, pointEncode, pointMul } from "./curve.js";
import { hkdf, seal, unseal, sha256, hashToScalar, randomBytes } from "./primitives.js";

export const KEM_VERSION = new TextEncoder().encode("se-kem-v1");
export const DEK_LEN = 32;

async function derive(sharedPoint, ephPub, recipientPub) {
  const ss = pointEncode(sharedPoint);
  const salt = await sha256(concat(ephPub, recipientPub));
  const okm = await hkdf(ss, salt, KEM_VERSION, 64);
  return [okm.subarray(0, 32), okm.subarray(32, 64)];
}

export function newDek() {
  return randomBytes(DEK_LEN);
}

/** 把 DEK 封装给某个用户，返回可公开存放的 capsule。 */
export async function encapsulate(recipientPubHex, dek, aad = new Uint8Array(0)) {
  const recipientPub = pointDecode(recipientPubHex);
  const ephPriv = await hashToScalar(randomBytes(32));
  const ephPub = pointMul(ephPriv);
  const shared = pointMul(ephPriv, recipientPub);
  if (shared === null) throw new Error("非法接收方公钥");
  const [kEnc, kMac] = await derive(shared, pointEncode(ephPub), pointEncode(recipientPub));
  const ct = await seal(kEnc, kMac, dek, aad);
  return {
    v: 1,
    alg: "ECIES-secp256k1+HKDF-SHA256+AESCTR-HMAC",
    eph: bytesToHex(pointEncode(ephPub)),
    ct: bytesToHex(ct),
  };
}

/** 用接收方私钥解封装，MAC 校验失败抛错（不返回任何明文）。 */
export async function decapsulate(capsule, recipientPrivHex, aad = new Uint8Array(0)) {
  if (!capsule) throw new Error("缺少密钥封装");
  if (Number(capsule.v || 0) !== 1) throw new Error(`不支持的 KEM 版本：${capsule.v}`);
  const eph = pointDecode(capsule.eph);
  const priv = BigInt("0x" + recipientPrivHex.replace(/^0x/, ""));
  if (priv <= 0n) throw new Error("非法私钥");
  const recipientPub = pointMul(priv);
  const shared = pointMul(priv, eph);
  if (shared === null) throw new Error("非法临时公钥");
  const [kEnc, kMac] = await derive(shared, pointEncode(eph), pointEncode(recipientPub));
  return unseal(kEnc, kMac, hexToBytes(capsule.ct), aad);
}
