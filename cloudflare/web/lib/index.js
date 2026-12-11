// 客户端索引构建 —— 对齐 se/index/inverted_index.py。
//
// tag = HMAC(K_epoch, "kw:"||词)[:16]，docId = HMAC(K_docid, "doc:"||文件名)[:16]。
// 云端拿到的是这两个 16 字节摘要，反推不出词，也认不出文件。

import { concat, hexToBytes, bytesToHex, utf8, uint32be } from "./bytes.js";
import { hkdf, hmacSha256, sha256 } from "./primitives.js";
import { MerkleTree } from "./merkle.js";
import { canonical } from "./canonical.js";

const FS_INFO = utf8("se-v1/fs/next");

/** 前向安全密钥链：K_{t+1} = HKDF(K_t, "se-v1/fs/next") */
export async function epochKey(kIdx, epoch) {
  if (epoch <= 0) return kIdx;
  let key = kIdx;
  for (let i = 0; i < epoch; i++) key = await hkdf(key, new Uint8Array(0), FS_INFO, 32);
  return key;
}

export async function keywordTag(kIdx, term, epoch = 0) {
  const key = epoch ? await epochKey(kIdx, epoch) : kIdx;
  const digest = await hmacSha256(key, utf8("kw:" + term));
  return bytesToHex(digest.subarray(0, 16));
}

export async function docPseudonym(kDocid, name) {
  const digest = await hmacSha256(kDocid, utf8("doc:" + name));
  return bytesToHex(digest.subarray(0, 16));
}

/** 叶子载荷 = tag(16B) || df(4B) || listHash(32B) */
export function leafPayload(tag, df, listHash) {
  return concat(hexToBytes(tag), uint32be(df), hexToBytes(listHash));
}

/** 倒排列表摘要：H(tag || 规范编码([[docId, tf], ...])) */
export async function postingListHash(tag, docs) {
  const payload = Object.keys(docs).sort().map((d) => [d, docs[d]]);
  const body = utf8(canonical(payload));
  return bytesToHex(await sha256(concat(hexToBytes(tag), body)));
}

/**
 * 由「文件名 → 文本」构造完整索引。
 * @returns {{entries: Array, postings: Array, indexDocs: Array, root: string, stats: object}}
 */
export async function buildIndex({ kIdx, kDocid, documents, tokenizer, epoch = 0 }) {
  const key = await epochKey(kIdx, epoch);
  const perDoc = [];
  const entriesMap = new Map();          // tag → {docs: {docId: tf}}

  for (let docno = 0; docno < documents.length; docno++) {
    const { filename, text } = documents[docno];
    const docId = await docPseudonym(kDocid, filename);
    const tf = tokenizer.termFreq(text);
    perDoc.push({ doc_id: docId, docno, filename, tf });
    for (const [term, count] of Object.entries(tf)) {
      const tag = await keywordTag(key, term);
      const entry = entriesMap.get(tag) || { docs: {} };
      entry.docs[docId] = (entry.docs[docId] || 0) + count;
      entriesMap.set(tag, entry);
    }
  }

  const tags = [...entriesMap.keys()].sort();
  const entries = [];
  const postings = [];
  const leaves = [];

  for (const tag of tags) {
    const docs = entriesMap.get(tag).docs;
    const df = Object.keys(docs).length;
    const listHash = await postingListHash(tag, docs);
    const leaf = leafPayload(tag, df, listHash);
    entries.push({ tag, epoch, df, list_hash: listHash, leaf: bytesToHex(leaf) });
    leaves.push(leaf);
    for (const [docId, tf] of Object.entries(docs)) postings.push({ tag, doc_id: docId, tf });
  }

  const tree = await MerkleTree.build(leaves);
  return {
    entries,
    postings,
    indexDocs: perDoc.map((d) => ({ doc_id: d.doc_id, docno: d.docno })),
    root: tree.rootHex,
    stats: {
      root: tree.rootHex,
      keyword_count: tags.length,
      doc_count: documents.length,
      leaf_count: tree.size,
      postings: postings.length,
      epoch,
    },
  };
}
