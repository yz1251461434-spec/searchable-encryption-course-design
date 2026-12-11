// 主密钥与功能密钥派生 —— 对齐 se/keys.py。
//
// 一把主密钥，按用途标签派生出互不相通的子密钥（一钥一用）：
//   k_file  文件加密 / k_mac 完整性 / k_idx 陷门 PRF / k_docid 文档假名
// 浏览器版把这把密钥存在 IndexedDB，不上传任何一部分。

import { bytesToHex, hexToBytes, utf8 } from "./bytes.js";
import { hkdf, randomBytes } from "./primitives.js";

export class MasterKey {
  constructor({ master, salt, version = 1, meta = {} }) {
    this.master = master;
    this.salt = salt;
    this.version = version;
    this.meta = meta;
  }

  static generate() {
    return new MasterKey({ master: randomBytes(32), salt: randomBytes(16) });
  }

  /** derive(label) = HKDF(MSK, salt, "se-v1/" || label) */
  async derive(label, length = 32) {
    return hkdf(this.master, this.salt, utf8("se-v1/" + label), length);
  }

  async kFile() { return this.derive("file"); }
  async kMac() { return this.derive("mac"); }
  async kIdx() { return this.derive("index"); }
  async kDocid() { return this.derive("docid"); }

  /** 不同角色派生不同链上账户私钥 */
  async chainSeed(role) {
    const raw = await this.derive("chain/" + role);
    let n = 0n;
    for (const b of raw) n = (n << 8n) | BigInt(b);
    return n === 0n ? 1n : n;
  }

  toJSON() {
    return {
      version: this.version,
      master: bytesToHex(this.master),
      salt: bytesToHex(this.salt),
      meta: this.meta,
    };
  }

  static fromJSON(data) {
    return new MasterKey({
      master: hexToBytes(data.master),
      salt: hexToBytes(data.salt),
      version: Number(data.version || 1),
      meta: data.meta || {},
    });
  }
}

/** 逐文件密钥 = HKDF(K_file, info="se-v1/file:" || docId) */
export async function fileKey(kFile, docId) {
  return hkdf(kFile, new Uint8Array(0), utf8("se-v1/file:" + docId), 32);
}

/** 由 DEK 派生正文加密子密钥（一钥一用，不直接拿 DEK 加密） */
export async function documentEncKey(dek) {
  return hkdf(dek, new Uint8Array(0), utf8("se-v1/doc-enc"), 32);
}

/** 由 DEK 派生 MAC 子密钥 */
export async function documentMacKey(dek) {
  return hkdf(dek, new Uint8Array(0), utf8("se-v1/doc-mac"), 32);
}
