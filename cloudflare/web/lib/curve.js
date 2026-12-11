// secp256k1 群运算（纯 BigInt，同步）——逐行对齐 se/crypto/ecdsa.py。
//
// 为什么不用 WebCrypto：浏览器只提供 P-256 / P-384 / P-521 的 ECDH，
// 没有 secp256k1。而本项目所有胶囊、Pedersen 承诺、链上签名都建立在
// secp256k1 上，换曲线等于换协议、旧密文全废。所以这里照 Python 原
// 实现移植一套，保证两边字节相同。
//
// 编码约定也与 Python 一致：公钥是 64 字节未压缩 x||y（不是 33 字节压缩）。

export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const A = 0n;
const B = 7n;

export const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
export const G = Object.freeze([GX, GY]);

/** JS 的 % 对负数返回负值，Python 的 % 恒非负 —— 这里统一成 Python 语义。 */
function mod(a, m) {
  const r = a % m;
  return r < 0n ? r + m : r;
}

/** 模逆（扩展欧几里得），结果与 Python 的 pow(x, P-2, P) 相同。 */
function inv(a, m) {
  let oldR = mod(a, m);
  let r = m;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    const nr = oldR - q * r;
    oldR = r;
    r = nr;
    const ns = oldS - q * s;
    oldS = s;
    s = ns;
  }
  if (oldR !== 1n) throw new Error("元素不可逆（模数非素数或输入为 0）");
  return mod(oldS, m);
}

/** 点加：仿射坐标，None 表示无穷远点（这里用 null）。 */
export function pointAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && mod(y1 + y2, P) === 0n) return null;
  let lam;
  if (x1 === x2 && y1 === y2) {
    lam = mod((3n * x1 * x1 + A) * inv(mod(2n * y1, P), P), P);
  } else {
    lam = mod(mod(y2 - y1, P) * inv(mod(x2 - x1, P), P), P);
  }
  const x3 = mod(lam * lam - x1 - x2, P);
  const y3 = mod(lam * mod(x1 - x3, P) - y1, P);
  return [x3, y3];
}

/** 标量乘：double-and-add，与 Python 的 _mul 同构。 */
function mul(k, point) {
  let result = null;
  let addend = point;
  let n = k;
  while (n > 0n) {
    if (n & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return result;
}

export function pointMul(k, point = G) {
  return mul(mod(k, N), point);
}

/** 64 字节 x||y。 */
export function pointEncode(point) {
  const out = new Uint8Array(64);
  out.set(hex32(point[0]), 0);
  out.set(hex32(point[1]), 32);
  return out;
}

function hex32(value) {
  let h = value.toString(16);
  if (h.length > 64) throw new Error("坐标超出 32 字节");
  h = h.padStart(64, "0");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

/** 解码并校验点在曲线上（拒绝非曲线点，防无效曲线攻击）。 */
export function pointDecode(data) {
  const raw = typeof data === "string" ? hexToBytesLoose(data) : data;
  if (raw.length !== 64) throw new Error("公钥必须是 64 字节（x||y）");
  let x = 0n;
  let y = 0n;
  for (let i = 0; i < 32; i++) x = (x << 8n) | BigInt(raw[i]);
  for (let i = 32; i < 64; i++) y = (y << 8n) | BigInt(raw[i]);
  if (x >= P || y >= P) throw new Error("点不在 secp256k1 曲线上");
  if (mod(y * y - (x * x * x + B), P) !== 0n) throw new Error("点不在 secp256k1 曲线上");
  return [x, y];
}

function hexToBytesLoose(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export { mod, inv };
