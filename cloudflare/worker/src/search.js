// 云端检索与可验证应答包 —— 对齐 se/cloud.py::search + inverted_index.proof_bundle。
//
// 云端只做三件事：查 tag、算集合、附 Merkle 路径。它不知道 tag 对应
// 哪个词，也不知道密文里是什么。这三件事是它全部的"智能"。

import { MerkleTree } from "../../web/lib/merkle.js";
import { canonical } from "../../web/lib/canonical.js";
import { sha256Hex } from "../../web/lib/primitives.js";
import { hexToBytes, uint32be } from "../../web/lib/bytes.js";

/** 叶子载荷 = tag(16B) || df(4B, 大端) || listHash(32B)，共 52 字节。 */
export function leafPayload(tag, df, listHash) {
  const out = new Uint8Array(52);
  out.set(hexToBytes(tag), 0);
  out.set(uint32be(df), 16);
  out.set(hexToBytes(listHash), 32);
  return out;
}

/** 倒排列表摘要：H(tag || 规范编码([[docId, tf], ...])) */
export async function postingListHash(tag, docs) {
  const payload = Object.keys(docs).sort().map((d) => [d, docs[d]]);
  const body = new TextEncoder().encode(canonical(payload));
  const tagBytes = hexToBytes(tag);
  const joined = new Uint8Array(tagBytes.length + body.length);
  joined.set(tagBytes, 0);
  joined.set(body, tagBytes.length);
  return sha256Hex(joined);
}

// 树按 epoch+root 缓存：同一 isolate 内连续查询不必每次重算 800 个 hash。
const treeCache = new Map();

async function buildTree(store, epoch, root) {
  const key = `${epoch}:${root}`;
  const hit = treeCache.get(key);
  if (hit) return hit;

  const rows = await store.leaves(epoch);
  const tree = await MerkleTree.build(rows.map((r) => hexToBytes(r.leaf)));
  const order = rows.map((r) => r.tag);
  const meta = new Map(rows.map((r, i) => [r.tag, {
    pos: i, df: r.df, list_hash: r.list_hash, leaf: r.leaf,
  }]));
  const entry = { tree, order, meta };
  if (treeCache.size > 4) treeCache.clear();
  treeCache.set(key, entry);
  return entry;
}

/** 组内 OR、组间 AND/OR。 */
function matchGroups(groupSets, mode) {
  if (!groupSets.length) return [];
  let hits = groupSets[0];
  for (const s of groupSets.slice(1)) {
    hits = mode === "AND"
      ? new Set([...hits].filter((d) => s.has(d)))
      : new Set([...hits, ...s]);
  }
  return [...hits].sort();
}

export async function searchIndex(store, trapdoor, verifyMode = "full") {
  const idxMeta = await store.indexMeta();
  const idxEpoch = Number(idxMeta.epoch || 0);
  const tpEpoch = Number(trapdoor.epoch || 0);
  if (idxEpoch && tpEpoch !== idxEpoch) {
    throw new PermissionError(
      `陷门已过期（前向安全）：陷门基于第 ${tpEpoch} 代索引，当前为第 ${idxEpoch} 代，` +
      "请用最新索引重新生成");
  }

  const owner = await store.meta("owner");
  const user = trapdoor.user || "";
  if (owner && user && !(await store.hasAccess(owner, user))) {
    throw new PermissionError(`用户 ${user} 未在账本中获得访问授权`);
  }

  const tags = [...new Set(trapdoor.tags || [])];
  let groups = (trapdoor.groups || []).map((g) => [...g]);
  if (!groups.length && tags.length) groups = [tags];
  const mode = String(trapdoor.mode || "AND").toUpperCase();
  if (!["AND", "OR"].includes(mode)) throw new Error("mode 只能是 AND 或 OR");

  const { tree, meta: leafMeta } = await buildTree(store, idxEpoch, idxMeta.root);
  const postings = await store.postingsForTags(tags);
  const byTag = new Map();
  for (const p of postings) {
    if (!byTag.has(p.tag)) byTag.set(p.tag, {});
    byTag.get(p.tag)[p.doc_id] = p.tf;
  }

  const groupSets = groups.map((g) => {
    const s = new Set();
    for (const t of g) {
      const docs = byTag.get(t);
      if (docs) for (const d of Object.keys(docs)) s.add(d);
    }
    return s;
  });
  const rawHits = matchGroups(groupSets, mode);

  const scores = {};
  const entries = [];
  for (const tag of tags) {
    const docs = byTag.get(tag);
    if (!docs) {
      entries.push({ tag, present: false });
      continue;
    }
    const row = leafMeta.get(tag);
    const sortedDocs = {};
    for (const d of Object.keys(docs).sort()) sortedDocs[d] = docs[d];
    entries.push({
      tag,
      present: true,
      df: row.df,
      list_hash: row.list_hash,
      leaf: row.leaf,
      proof: tree.proof(row.pos),
      docs: sortedDocs,
    });
    for (const [d, tf] of Object.entries(docs)) {
      scores[d] = (scores[d] || 0) + 1 + Math.log1p(tf);
    }
  }

  const hits = rawHits.sort((a, b) => (scores[b] || 0) - (scores[a] || 0) || (a < b ? -1 : 1));
  const roundedScores = {};
  for (const d of hits) roundedScores[d] = round4(scores[d] || 0);

  // digest 模式下先摘掉倒排列表再算摘要 —— 与 Python 求值顺序一致
  if (verifyMode === "digest") {
    for (const e of entries) {
      delete e.docs;
      if (!e.present) e.present = false;
    }
  }

  const digest = await sha256Hex(new TextEncoder().encode(canonical({
    request_id: trapdoor.request_id,
    root: idxMeta.root,
    entries,
    hits: [...hits].sort(),
    groups,
  })));

  return {
    request_id: trapdoor.request_id,
    owner,
    server: "cloudflare-d1",
    served_at: Math.round(Date.now() / 10) / 100,
    mode,
    tags,
    groups,
    root: idxMeta.root,
    index_version: idxMeta.version,
    hits,
    scores: roundedScores,
    entries,
    verify_mode: verifyMode,
    bundle_digest: digest,
  };
}

const round4 = (x) => Math.round(x * 10000) / 10000;

export class PermissionError extends Error {
  constructor(message) {
    super(message);
    this.name = "PermissionError";
    this.status = 403;
  }
}
