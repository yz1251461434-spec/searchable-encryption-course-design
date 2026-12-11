// 逐字节对拍：JS 实现 vs Python 权威向量。
//
//   node cloudflare/test/parity.mjs
//
// 全绿才说明两套实现可互换：旧库里的 tag 能被 JS 查中，Python 封的胶囊
// 能被浏览器解开，反之亦然。

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { bytesToHex, hexToBytes, concat, utf8, bytesToBigInt, bigIntToBytes } from "../web/lib/bytes.js";
import { pointMul, pointEncode, G } from "../web/lib/curve.js";
import {
  hkdf, hmacSha256, sha256, sha256Hex, aesCtrEncrypt, unseal,
  hashToScalar, MAC_LEN,
} from "../web/lib/primitives.js";
import { encapsulate, decapsulate } from "../web/lib/kem.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, "vectors.json"), "utf8"));

let pass = 0;
let fail = 0;
const t0 = performance.now();

function check(name, actual, expected) {
  if (actual === expected) {
    pass++;
    console.log(`  ok   ${name}`);
  } else {
    fail++;
    console.log(`  FAIL ${name}\n       期望 ${expected}\n       实际 ${actual}`);
  }
}

// ---------------------------------------------------------------- 1. 曲线
const priv = BigInt("0x" + V.curve.priv);
const pub = pointEncode(pointMul(priv));
check("公钥（私钥=1 应为生成元 G）", bytesToHex(pub), V.curve.pub);
check("生成元 G 的 x 坐标", G[0].toString(16).padStart(64, "0"),
      "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

const addr = "0x" + (await sha256Hex(concat(new Uint8Array([1]), pub))).slice(0, 40);
check("地址 SHA256(0x01||pub)[:20]", addr, V.curve.address);

const h2s = await hashToScalar(hexToBytes("deadbeef"));
check("hash_to_scalar(deadbeef)", h2s.toString(16).padStart(64, "0"),
      V.curve.hash_to_scalar_of_deadbeef);

// ---------------------------------------------------------------- 2. HKDF / HMAC
const okm = await hkdf(hexToBytes(V.hkdf.key), hexToBytes(""), utf8(V.hkdf.info), V.hkdf.len);
check("HKDF-SHA256(se-v1/doc-enc)", bytesToHex(okm), V.hkdf.okm);

const mac = await hmacSha256(hexToBytes(V.hmac.key), utf8(V.hmac.msg));
check("HMAC-SHA256(kw:糖尿病)", bytesToHex(mac), V.hmac.out);

// ---------------------------------------------------------------- 3. 前向安全密钥链
const kIdx = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const FS_INFO = utf8("se-v1/fs/next");
for (const item of V.kdf_chain) {
  let key = kIdx;
  for (let e = 0; e < item.epoch; e++) key = await hkdf(key, new Uint8Array(0), FS_INFO, 32);
  check(`epoch_key(K_idx, ${item.epoch})`, bytesToHex(key), item.key);
}

// ---------------------------------------------------------------- 4. 索引 tag
for (const item of V.tags) {
  let key = kIdx;
  if (item.epoch > 0) for (let e = 0; e < item.epoch; e++) key = await hkdf(key, new Uint8Array(0), FS_INFO, 32);
  const tag = bytesToHex((await hmacSha256(key, utf8("kw:" + item.term))).subarray(0, 16));
  check(`keyword_tag(${item.term}, epoch=${item.epoch})`, tag, item.tag);
}

// K_docid = bytes(range(32, 64))
const kDocId = hexToBytes("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
const pseudo = bytesToHex(
  (await hmacSha256(kDocId, utf8("doc:" + V.docid.name))).subarray(0, 16));
check("doc_pseudonym(doc01_内分泌门诊病历.txt)", pseudo, V.docid.pseudo);

// ---------------------------------------------------------------- 5. Encrypt-then-MAC
const s = V.seal;
const ctOnly = await aesCtrEncrypt(hexToBytes(s.enc_key), hexToBytes(s.nonce), hexToBytes(s.plaintext));
const tag = (await hmacSha256(hexToBytes(s.mac_key),
  concat(hexToBytes(s.aad), hexToBytes(s.nonce), ctOnly))).subarray(0, MAC_LEN);
const rebuilt = bytesToHex(concat(hexToBytes(s.nonce), ctOnly, tag));
check("seal() 密文逐字节", rebuilt, s.blob);

const opened = await unseal(hexToBytes(s.enc_key), hexToBytes(s.mac_key),
  hexToBytes(s.blob), hexToBytes(s.aad));
check("unseal() 还原明文", bytesToHex(opened), s.plaintext);

// 篡改一个字节必须失败
const tampered = hexToBytes(s.blob);
tampered[tampered.length - 1] ^= 0xff;
let caught = false;
try {
  await unseal(hexToBytes(s.enc_key), hexToBytes(s.mac_key), tampered, hexToBytes(s.aad));
} catch {
  caught = true;
}
check("unseal() 拒绝被篡改的密文", String(caught), "true");

// ---------------------------------------------------------------- 6. KEM 胶囊
const kem = V.kem;
// 6a. Python 用固定种子导出临时公钥：JS 必须算出同一个点
const ephPriv = await hashToScalar(hexToBytes(kem.eph_seed));
check("临时公钥（由 eph_seed 派生）", bytesToHex(pointEncode(pointMul(ephPriv))), kem.capsule.eph);

// 6b. Python 封的胶囊，JS 能解
const dek = await decapsulate(kem.capsule, kem.recipient_priv, hexToBytes(kem.aad));
check("decapsulate(Python 胶囊) → DEK", bytesToHex(dek), kem.dek);

// 6c. JS 封装 → JS 解封（往返）
const myCapsule = await encapsulate(kem.recipient_pub, hexToBytes(kem.dek), hexToBytes(kem.aad));
const back = await decapsulate(myCapsule, kem.recipient_priv, hexToBytes(kem.aad));
check("JS 封装→解封 往返", bytesToHex(back), kem.dek);

// 6d. 换错人（私钥不匹配）必须解不开
let wrongRejected = false;
try {
  await decapsulate(kem.capsule, "0".repeat(63) + "2", hexToBytes(kem.aad));
} catch {
  wrongRejected = true;
}
check("错误的私钥无法解封", String(wrongRejected), "true");

// 6e. AAD 错配必须失败（防把胶囊挪到别的文档 ID 下）
let aadRejected = false;
try {
  await decapsulate(kem.capsule, kem.recipient_priv, utf8("doc-2"));
} catch {
  aadRejected = true;
}
check("AAD 错配无法解封", String(aadRejected), "true");

// ---------------------------------------------------------------- 7. 反向：JS → Python
const exported = {
  capsule: myCapsule,
  dek: kem.dek,
  recipient_pub: kem.recipient_pub,
  aad: kem.aad,
};
writeFileSync(join(HERE, "js_capsule.json"), JSON.stringify(exported, null, 2), "utf8");

// ---------------------------------------------------------------- 性能
const benchStart = performance.now();
for (let i = 0; i < 20; i++) pointMul(1n + BigInt(i) * 123456789n);
const perMul = (performance.now() - benchStart) / 20;

const dt = performance.now() - t0;
console.log(`\n${pass} 项通过, ${fail} 项失败 · 总耗时 ${dt.toFixed(0)} ms`);
console.log(`标量乘平均 ${perMul.toFixed(1)} ms/次（浏览器里每篇文档封装/解封各需 1~2 次）`);
process.exit(fail === 0 ? 0 : 1);
