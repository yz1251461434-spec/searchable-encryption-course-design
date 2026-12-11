// 数据使用者（DU）—— 对齐 se/user.py 的 expand_query / trapdoor / 解密。
//
// 陷门在这里生成：原始查询词 → 分词 → 扩展 → HMAC → 16 字节 tag。
// 出浏览器的只有 tag 和组结构，查询词本身永不上网。

import { toBase64, fromBase64, utf8, unutf8 } from "./bytes.js";
import { decapsulate } from "./kem.js";
import { unseal } from "./primitives.js";
import { documentEncKey, documentMacKey } from "./keys.js";
import { epochKey, keywordTag } from "./index.js";

export class DataUser {
  constructor({ kIdx, kDocid, kemPrivHex, address, tokenizer, pipeline, ownerAddress = "" }) {
    this.kIdx = kIdx;
    this.kDocid = kDocid;
    this.kemPrivHex = kemPrivHex;
    this.address = address;
    this.tokenizer = tokenizer;
    this.pipeline = pipeline;
    this.ownerAddress = ownerAddress;
  }

  /** 原始词 → 扩展候选分组（组内 OR，组间 AND） */
  expandQuery(query) {
    const base = this.tokenizer.terms(query);
    const groups = [];
    for (const term of base) {
      const cands = this.pipeline ? this.pipeline.expand([term]) : [{ term, weight: 1, sources: ["query"] }];
      groups.push({ base: term, candidates: cands });
    }
    return groups;
  }

  async trapdoor(query, { mode = "AND", epoch = 0, version = 1 } = {}) {
    const key = await epochKey(this.kIdx, epoch);
    const plan = this.expandQuery(query);
    const tagGroups = [];
    const flatTags = [];
    const flatPlan = [];

    for (const group of plan) {
      const tags = [];
      for (const cand of group.candidates) {
        const tag = await keywordTag(key, cand.term);
        if (!tags.includes(tag)) tags.push(tag);
        flatPlan.push({ ...cand, base: group.base, tag });
        if (!flatTags.includes(tag)) flatTags.push(tag);
      }
      tagGroups.push(tags);
    }

    const requestId = "0x" + [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, "0")).join("");

    return {
      trapdoor: {
        request_id: requestId,
        user: this.address,
        mode: mode.toUpperCase(),
        tags: flatTags,
        groups: tagGroups,
        index_version: version,
        epoch,
        issued_at: Math.round(Date.now() / 10) / 100,
        expanded: flatTags.length > tagGroups.length,
      },
      plan: flatPlan,
    };
  }

  /** 用胶囊里的 DEK 解开密文，返回 {header, text} */
  async decrypt(blobB64, capsule, docId) {
    if (!capsule) throw new Error("没有该文档的胶囊，无法解密");
    const dek = await decapsulate(capsule, this.kemPrivHex, utf8(docId));
    const blob = fromBase64(blobB64);
    const payload = await unseal(await documentEncKey(dek), await documentMacKey(dek),
      blob, utf8(docId));
    const raw = unutf8(payload);
    const cut = raw.indexOf("\n");
    if (cut < 0) throw new Error("密文格式非法：缺少头部");
    return { header: JSON.parse(raw.slice(0, cut)), text: raw.slice(cut + 1) };
  }
}

export { toBase64, fromBase64 };
