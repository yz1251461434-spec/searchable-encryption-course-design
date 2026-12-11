// Cloudflare Worker 入口：只做云端该做的事 —— 存密文、按 tag 查、签发证明。
//
// 它没有私钥、没有 DEK、没有明文；所有解密发生在浏览器里。
// 这不是"把后端搬上去"的妥协，反而比本地版更接近题目的威胁模型：
// 云服务器真的成了不可信第三方，而不是"我们相信它所以才放它那"。

import { Store } from "./store.js";
import { searchIndex, PermissionError } from "./search.js";

const routes = [];

function on(method, pattern, handler) {
  routes.push({ method, re: new RegExp(`^${pattern}$`), handler });
}

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
});

const now = () => Math.round(Date.now() / 10) / 100;

// ---------------------------------------------------------------- 基础
on("GET", "/api/health", async () => json({
  ok: true, service: "cloud", runtime: "cloudflare-worker+d1", time: now(),
}));

on("GET", "/api/summary", async ({ store }) => json(await store.summary()));

on("POST", "/api/owner", async ({ store, body }) => {
  const address = String(body.address || "").trim();
  if (!/^0x[0-9a-f]{40}$/.test(address)) throw new Error("拥有者地址格式非法");
  await store.setMeta("owner", address);
  await store.audit({ actor: address, action: "set_owner", target: address });
  return json({ ok: true, owner: address });
});

// ---------------------------------------------------------------- 文档
on("GET", "/api/manifest", async ({ store }) => {
  const docs = await store.listDocuments();
  const out = {};
  for (const d of docs) {
    out[d.doc_id] = { size: d.size, created_at: d.created_at, updated_at: d.updated_at, kem: !!d.kem };
  }
  return json(out);
});

on("GET", "/api/documents", async ({ store }) => json({ documents: await store.listDocuments() }));

on("POST", "/api/doc", async ({ store, body }) => {
  if (!body.doc_id || !body.blob) throw new Error("缺少 doc_id 或密文 blob");
  const blob = String(body.blob);
  await store.putDocument({
    doc_id: body.doc_id,
    filename: body.filename || body.doc_id,
    size: blob.length,
    kem: body.kem !== false,
    blob,
  });
  await store.audit({
    actor: body.owner || "", action: "ingest", target: body.doc_id,
    detail: `密文 ${blob.length} B`,
  });
  return json({ ok: true, doc_id: body.doc_id, stored_bytes: blob.length });
});

on("GET", "/api/doc/(?<id>[0-9a-f]{1,64})", async ({ store, params }) => {
  const row = await store.getDocument(params.id);
  if (!row) return json({ error: "文档不存在" }, 404);
  await store.audit({ actor: "", action: "download", target: row.doc_id });
  return json(row);
});

on("DELETE", "/api/doc/(?<id>[0-9a-f]{1,64})", async ({ store, params }) => {
  await store.deleteDocument(params.id);
  await store.audit({ action: "delete", target: params.id });
  return json({ ok: true, doc_id: params.id });
});

// ---------------------------------------------------------------- 索引
on("POST", "/api/index", async ({ store, body }) => {
  const entries = body.entries || [];
  const postings = body.postings || [];
  if (!entries.length) throw new Error("索引为空");
  await store.replaceIndex({
    epoch: Number(body.epoch || 0),
    entries,
    postings,
    indexDocs: body.index_docs || [],
    root: String(body.root || ""),
    version: Number(body.version || 1),
  });
  await store.setMeta("index_size", body.index_size || 0);
  await store.audit({
    actor: body.owner || "", action: "commit_index", target: String(body.root || "").slice(0, 16),
    detail: `${entries.length} 条目 / ${postings.length} 倒排 / epoch=${body.epoch || 0}`,
  });
  return json({ ok: true, entries: entries.length, postings: postings.length });
});

on("GET", "/api/index/meta", async ({ store }) => json(await store.indexMeta()));

/** 恢复索引：把 tag→倒排 重新组装成客户端可校验的形态。 */
on("GET", "/api/index", async ({ store }) => {
  const meta = await store.indexMeta();
  const rows = await store.leaves(meta.epoch);
  const postings = (await store.db.prepare("SELECT tag, doc_id, tf FROM postings").all()).results;
  const entries = {};
  for (const r of rows) {
    entries[r.tag] = { df: r.df, list_hash: r.list_hash, leaf: r.leaf, docs: {} };
  }
  for (const p of postings) {
    if (entries[p.tag]) entries[p.tag].docs[p.doc_id] = p.tf;
  }
  return json({ version: meta.version, epoch: meta.epoch, root: meta.root, entries });
});

/** 云端"看得见"的全部关键词：只有 16 字节 tag，没有任何明文。 */
on("GET", "/api/keywords", async ({ store }) => {
  const meta = await store.indexMeta();
  const rows = await store.leaves(meta.epoch);
  return json({
    epoch: meta.epoch,
    count: rows.length,
    tags: rows.map((r) => ({ tag: r.tag, df: r.df })),
    note: "这些是 HMAC 之后的 tag，云端无法反推原始关键词",
  });
});

// ---------------------------------------------------------------- 检索
on("POST", "/api/search", async ({ store, body }) => {
  const trapdoor = body.trapdoor;
  if (!trapdoor || !(trapdoor.tags || []).length) throw new Error("缺少陷门（tags 为空）");
  try {
    const bundle = await searchIndex(store, trapdoor, body.verify_mode || "full");
    await store.audit({
      actor: trapdoor.user || "", action: "search", target: trapdoor.request_id || "",
      detail: `命中 ${bundle.hits.length} 篇, tags=${bundle.tags.length}`,
    });
    return json(bundle);
  } catch (exc) {
    if (exc instanceof PermissionError) {
      await store.audit({
        actor: trapdoor.user || "", action: "search_denied",
        target: trapdoor.request_id || "", ok: false, detail: exc.message,
      });
    }
    throw exc;
  }
});

// ---------------------------------------------------------------- 胶囊
on("GET", "/api/keyring", async ({ store }) => json(await store.keyring()));

on("POST", "/api/keyring", async ({ store, body }) => {
  const rows = [];
  for (const [docId, users] of Object.entries(body.capsules || {})) {
    for (const [user, capsule] of Object.entries(users)) rows.push({ doc_id: docId, user, capsule });
  }
  await store.putCapsules(rows);
  await store.audit({ action: "put_keyring", detail: `${rows.length} 个胶囊` });
  return json({ ok: true, capsules: rows.length });
});

on("GET", "/api/capsule/(?<doc>[0-9a-f]{1,64})/(?<user>0x[0-9a-fA-F]{1,64})",
  async ({ store, params }) => {
    const capsule = await store.getCapsule(params.doc, params.user);
    if (!capsule) return json({ error: "没有该用户的胶囊" }, 404);
    return json(capsule);
  });

on("DELETE", "/api/capsule/(?<doc>[0-9a-f]{1,64})/(?<user>0x[0-9a-fA-F]{1,64})",
  async ({ store, params }) => {
    const removed = await store.dropCapsule(params.doc, params.user);
    await store.audit({ action: "revoke", target: `${params.doc}/${params.user}` });
    return json({ ok: removed });
  });

// ---------------------------------------------------------------- 授权
on("GET", "/api/grants", async ({ store, body, query }) => {
  const owner = query.get("owner") || "";
  return json({ grants: await store.listGrants(owner) });
});

on("POST", "/api/grants", async ({ store, body }) => {
  const { owner, user, doc_ids } = body;
  if (!owner || !user) throw new Error("缺少 owner 或 user");
  await store.grant(owner, user, doc_ids || null);
  await store.audit({ actor: owner, action: "grant", target: user, detail: doc_ids ? doc_ids.length + " 篇" : "全部" });
  return json({ ok: true });
});

on("DELETE", "/api/grants", async ({ store, body }) => {
  await store.revokeGrant(body.owner, body.user);
  await store.audit({ actor: body.owner, action: "revoke_grant", target: body.user });
  return json({ ok: true });
});

// ---------------------------------------------------------------- 账本 / 审计
on("GET", "/api/audit", async ({ store, query }) => {
  const limit = Math.min(Number(query.get("limit") || 40), 200);
  return json({ rows: await store.auditTail(limit) });
});

on("GET", "/api/chain/blocks", async ({ store, query }) => {
  const limit = Math.min(Number(query.get("limit") || 20), 100);
  return json({ blocks: await store.blocks(limit), height: (await store.summary()).chain_height });
});

on("GET", "/api/chain/txs", async ({ store, query }) => {
  const limit = Math.min(Number(query.get("limit") || 30), 100);
  return json({ txs: await store.txs(limit) });
});

// ---------------------------------------------------------------- 分发
async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (!path.startsWith("/api/")) {
    return env.ASSETS.fetch(request);                // 静态前端
  }

  for (const route of routes) {
    if (route.method !== request.method) continue;
    const m = route.re.exec(path);
    if (!m) continue;

    let body = {};
    if (request.method === "POST" || request.method === "DELETE") {
      const text = await request.text();
      if (text) body = JSON.parse(text);
    }
    const ctx = {
      store: new Store(env),
      env,
      body,
      params: m.groups || {},
      query: url.searchParams,
      request,
    };
    const res = await route.handler(ctx);
    const headers = new Headers(res.headers);
    for (const [k, v] of Object.entries(corsHeaders())) headers.set(k, v);
    return new Response(res.body, { status: res.status, headers });
  }
  return json({ error: `没有这个接口：${request.method} ${path}` }, 404);
}

function corsHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
    "access-control-allow-headers": "content-type",
  };
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (exc) {
      const status = exc.status || 400;
      return json({ error: exc.message || String(exc) }, status);
    }
  },
};
