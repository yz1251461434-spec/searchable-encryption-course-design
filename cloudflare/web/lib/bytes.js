// 字节工具：hex / utf8 / base64 互转，以及拼接与常数时间比较。
// 浏览器与 Worker 共用，不依赖 Buffer（Worker 没有 Node 的 Buffer）。

export const HEX = "0123456789abcdef";

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += HEX[bytes[i] >> 4] + HEX[bytes[i] & 15];
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2) throw new Error("hex 长度必须是偶数");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = parseInt(clean.substr(i * 2, 2), 16);
    if (Number.isNaN(b)) throw new Error(`非法 hex: ${clean.substr(i * 2, 2)}`);
    out[i] = b;
  }
  return out;
}

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export const utf8 = (s) => ENC.encode(s);
export const unutf8 = (b) => DEC.decode(b);

export function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function toBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function fromBase64(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** 常数时间比较：长度不同直接 false，等长则遍历全量再判断。 */
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** 大端字节 → BigInt */
export function bytesToBigInt(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

/** BigInt → 固定长度大端字节 */
export function bigIntToBytes(value, length = 32) {
  let hex = value.toString(16);
  if (hex.length > length * 2) throw new Error("数值超出目标长度");
  return hexToBytes(hex.padStart(length * 2, "0"));
}

/** 大端 uint32 → bytes（CTR 计数器用） */
export function uint32be(n) {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}
