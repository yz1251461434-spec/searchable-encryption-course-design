// 哈希 / HMAC / HKDF / AES-CTR / Encrypt-then-MAC —— 对齐 se/crypto/primitives.py。
//
// 这里全部走 WebCrypto（浏览器与 Workers 都原生支持），只有一处需要注意：
// Python 侧的 CTR 计数器块是 nonce(12B) || uint32_be(blockIndex)，
// 而 WebCrypto 的 AES-CTR 要求一个**16 字节**计数器并整体递增。
// 只要把 nonce 后面补 4 个 0 交给 WebCrypto，两者在数据量 < 64 GiB 时完全
// 等价（低位递增不会进位到 nonce 区）。这行注释就是为这个等价性留的凭证。

import {
  concat,
  constantTimeEqual,
  bytesToBigInt,
  bigIntToBytes,
  hexToBytes,
  bytesToHex,
} from "./bytes.js";
import { N } from "./curve.js";

const subtle = globalThis.crypto.subtle;

export const MAC_LEN = 16;
export const NONCE_LEN = 12;

export async function sha256(data) {
  return new Uint8Array(await subtle.digest("SHA-256", data));
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256(data));
}

export async function hmacSha256(key, msg) {
  const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, msg));
}

/** RFC 5869 HKDF-SHA256，与 Python 的 hkdf() 逐字节一致。 */
export async function hkdf(keyMaterial, salt, info, length = 32) {
  const prk = await hmacSha256(salt && salt.length ? salt : new Uint8Array(32), keyMaterial);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let counter = 1;
  let at = 0;
  while (at < length) {
    t = await hmacSha256(prk, concat(t, info, new Uint8Array([counter])));
    const take = Math.min(t.length, length - at);
    out.set(t.subarray(0, take), at);
    at += take;
    counter += 1;
  }
  return out;
}

/** CTR 计数器块：nonce(12) || 0x00000000，交给 WebCrypto 整体递增。 */
function counterBlock(nonce) {
  if (nonce.length !== NONCE_LEN) throw new Error("nonce 必须为 12 字节");
  return concat(nonce, new Uint8Array(4));
}

export async function aesCtrXor(key, nonce, data) {
  if (key.length !== 32) throw new Error("AES-256 需要 32 字节密钥");
  if (data.length === 0) return new Uint8Array(0);
  const k = await subtle.importKey("raw", key, { name: "AES-CTR" }, false, ["encrypt", "decrypt"]);
  const algo = { name: "AES-CTR", counter: counterBlock(nonce), length: 32 };
  // CTR 自反：加解密是同一个操作
  return new Uint8Array(await subtle.encrypt(algo, k, data));
}

export const aesCtrEncrypt = aesCtrXor;
export const aesCtrDecrypt = aesCtrXor;

/** 返回 nonce || ciphertext || tag（Encrypt-then-MAC，tag 截断到 128 bit）。 */
export async function seal(encKey, macKey, plaintext, aad = new Uint8Array(0)) {
  const nonce = randomBytes(NONCE_LEN);
  const ct = await aesCtrEncrypt(encKey, nonce, plaintext);
  const tag = (await hmacSha256(macKey, concat(aad, nonce, ct))).subarray(0, MAC_LEN);
  return concat(nonce, ct, tag);
}

export async function unseal(encKey, macKey, blob, aad = new Uint8Array(0)) {
  if (blob.length < NONCE_LEN + MAC_LEN) throw new Error("密文长度非法");
  const nonce = blob.subarray(0, NONCE_LEN);
  const ct = blob.subarray(NONCE_LEN, blob.length - MAC_LEN);
  const tag = blob.subarray(blob.length - MAC_LEN);
  const expect = (await hmacSha256(macKey, concat(aad, nonce, ct))).subarray(0, MAC_LEN);
  if (!constantTimeEqual(tag, expect)) {
    throw new Error("完整性校验失败：密文被篡改或密钥不匹配");
  }
  return aesCtrDecrypt(encKey, nonce, ct);
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

/** 把任意字节映射成 [1, N) 的标量（与 Python hash_to_scalar 等价）。 */
export async function hashToScalar(data) {
  const digest = await sha256(data);
  return (bytesToBigInt(digest) % (N - 1n)) + 1n;
}

export { hexToBytes, bytesToHex, bigIntToBytes, concat, constantTimeEqual };
