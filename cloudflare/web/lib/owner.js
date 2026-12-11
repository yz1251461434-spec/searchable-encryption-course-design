// 数据拥有者（DO）—— 对齐 se/owner.py 的 ingest / finalize。
//
// 加密全部发生在浏览器：明文、DEK、主密钥一次都不经过网络。
// 发往云端的只有两样东西：密文 blob，和 HMAC 之后的 tag 行。

import { bytesToHex, toBase64, utf8 } from "./bytes.js";
import { seal } from "./primitives.js";
import { newDek, encapsulate } from "./kem.js";
import { documentEncKey, documentMacKey } from "./keys.js";
import { buildIndex, docPseudonym } from "./index.js";

export class DataOwner {
  constructor({ master, tokenizer, useKem = true }) {
    this.master = master;
    this.tokenizer = tokenizer;
    this.useKem = useKem;
    this.documents = [];        // {filename, text, docId}
    this.deks = new Map();      // docId → Uint8Array（只在本地）
    this.capsules = new Map();  // docId → {user: capsule}
  }

  /** 加密一篇文档，返回可直接上云的记录。 */
  async ingest(filename, text) {
    const kDocid = await this.master.kDocid();
    const docId = await docPseudonym(kDocid, filename);

    const header = JSON.stringify({
      name: filename,
      size: utf8(text).length,
      ingested_at: Math.round(Date.now() / 10) / 100,
      kem: this.useKem,
    });
    const payload = utf8(header + "\n" + text);

    if (this.useKem) {
      const dek = newDek();
      this.deks.set(docId, dek);
      const blob = await seal(await documentEncKey(dek), await documentMacKey(dek),
        payload, utf8(docId));
      this.documents.push({ filename, text, docId });
      return { docId, filename, blobB64: toBase64(blob), cipherBytes: blob.length };
    }
    throw new Error("浏览器版要求 KEM 模式（每文档独立 DEK），共享 K_file 模式已停用");
  }

  /** 用某个用户的公钥，为指定文档封装 DEK。 */
  async wrapFor(address, kemPubHex, docIds = null) {
    const targets = docIds || [...this.deks.keys()];
    let count = 0;
    for (const docId of targets) {
      const dek = this.deks.get(docId);
      if (!dek) continue;
      const capsule = await encapsulate(kemPubHex, dek, utf8(docId));
      if (!this.capsules.has(docId)) this.capsules.set(docId, {});
      this.capsules.get(docId)[address] = capsule;
      count++;
    }
    return count;
  }

  /** 构建倒排索引（所有文档一次成树）。 */
  async finalize({ epoch = 0, version = 1 } = {}) {
    if (!this.documents.length) throw new Error("没有可入库的文档");
    const kIdx = await this.master.kIdx();
    const kDocid = await this.master.kDocid();
    const result = await buildIndex({
      kIdx, kDocid,
      documents: this.documents.map((d) => ({ filename: d.filename, text: d.text })),
      tokenizer: this.tokenizer,
      epoch,
    });
    // 文档顺序可能因排序而变，按 docId 回填文件名
    const byId = new Map(this.documents.map((d) => [d.docId, d.filename]));
    result.docNames = Object.fromEntries(
      result.indexDocs.map((d) => [d.doc_id, byId.get(d.doc_id) || d.doc_id]));
    result.version = version;
    return result;
  }

  keyringBundle() {
    const capsules = {};
    for (const [docId, users] of this.capsules) capsules[docId] = users;
    return { v: 1, capsules };
  }
}
