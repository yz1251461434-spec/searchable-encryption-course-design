// D1 数据访问层：把 SQL 收在一处，路由里只谈业务。
//
// 口径与 webapp/db_store.py 一致：云端只写密文、tag、胶囊、审计，
// 任何一行都不含明文或密钥。

export class Store {
  constructor(env) {
    this.db = env.DB;
  }

  // ---------------------------------------------------------------- 元信息
  async meta(key) {
    const row = await this.db.prepare("SELECT value FROM meta WHERE key = ?").bind(key).first();
    return row ? row.value : null;
  }

  async setMeta(key, value) {
    await this.db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) " +
      "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .bind(key, String(value)).run();
  }

  async summary() {
    const [docs, tags, postings, blocks, audits] = await Promise.all([
      this.db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM documents").first(),
      this.db.prepare("SELECT COUNT(*) AS n FROM index_entries").first(),
      this.db.prepare("SELECT COUNT(*) AS n FROM postings").first(),
      this.db.prepare("SELECT COUNT(*) AS n FROM blocks").first(),
      this.db.prepare("SELECT COUNT(*) AS n FROM audit").first(),
    ]);
    return {
      documents: docs.n,
      cipher_bytes: docs.bytes,
      keyword_entries: tags.n,
      postings: postings.n,
      chain_height: blocks.n,
      audit_rows: audits.n,
      owner: await this.meta("owner"),
      epoch: Number(await this.meta("epoch") || 0),
      index_root: await this.meta("root"),
      index_version: Number(await this.meta("version") || 0),
    };
  }

  // ---------------------------------------------------------------- 文档
  async putDocument(rec) {
    const now = Date.now() / 1000;
    await this.db.prepare(
      "INSERT INTO documents (doc_id, filename, size, kem, created_at, updated_at, blob) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?) " +
      "ON CONFLICT(doc_id) DO UPDATE SET filename=excluded.filename, size=excluded.size, " +
      "kem=excluded.kem, updated_at=excluded.updated_at, blob=excluded.blob")
      .bind(rec.doc_id, rec.filename, rec.size, rec.kem ? 1 : 0, rec.created_at || now, now, rec.blob)
      .run();
  }

  async getDocument(docId) {
    return this.db.prepare(
      "SELECT doc_id, filename, size, kem, created_at, blob FROM documents WHERE doc_id = ?")
      .bind(docId).first();
  }

  async listDocuments() {
    return (await this.db.prepare(
      "SELECT doc_id, filename, size, kem, created_at, updated_at FROM documents ORDER BY created_at").all()).results;
  }

  async deleteDocument(docId) {
    await this.db.batch([
      this.db.prepare("DELETE FROM documents WHERE doc_id = ?").bind(docId),
      this.db.prepare("DELETE FROM postings WHERE doc_id = ?").bind(docId),
      this.db.prepare("DELETE FROM index_docs WHERE doc_id = ?").bind(docId),
      this.db.prepare("DELETE FROM capsules WHERE doc_id = ?").bind(docId),
    ]);
  }

  // ---------------------------------------------------------------- 索引
  /** 整批替换索引：先清后插，保证 epoch 换代是原子的。 */
  async replaceIndex({ epoch, entries, postings, indexDocs, root, version }) {
    const stmts = [
      this.db.prepare("DELETE FROM index_entries"),
      this.db.prepare("DELETE FROM postings"),
      this.db.prepare("DELETE FROM index_docs"),
    ];
    for (const e of entries) {
      stmts.push(this.db.prepare(
        "INSERT INTO index_entries (tag, epoch, df, list_hash, leaf) VALUES (?, ?, ?, ?, ?)")
        .bind(e.tag, epoch, e.df, e.list_hash, e.leaf));
    }
    for (const p of postings) {
      stmts.push(this.db.prepare("INSERT INTO postings (tag, doc_id, tf) VALUES (?, ?, ?)")
        .bind(p.tag, p.doc_id, p.tf));
    }
    for (const d of indexDocs) {
      stmts.push(this.db.prepare("INSERT INTO index_docs (doc_id, docno) VALUES (?, ?)")
        .bind(d.doc_id, d.docno));
    }
    for (let i = 0; i < stmts.length; i += 60) {
      await this.db.batch(stmts.slice(i, i + 60));
    }
    await this.setMeta("epoch", epoch);
    await this.setMeta("root", root);
    await this.setMeta("version", version);
  }

  async indexMeta() {
    const row = await this.db.prepare(
      "SELECT COUNT(*) AS n, COALESCE(MAX(epoch),0) AS epoch FROM index_entries").first();
    return {
      entries: row.n,
      epoch: row.epoch,
      root: await this.meta("root"),
      version: Number(await this.meta("version") || 0),
      index_size: Number(await this.meta("index_size") || 0),
    };
  }

  /** 叶子列表（按 tag 升序），用于重建 Merkle 树。 */
  async leaves(epoch) {
    return (await this.db.prepare(
      "SELECT tag, df, list_hash, leaf FROM index_entries WHERE epoch = ? ORDER BY tag")
      .bind(epoch).all()).results;
  }

  async postingsForTags(tags) {
    if (!tags.length) return [];
    const marks = tags.map(() => "?").join(",");
    return (await this.db.prepare(
      `SELECT tag, doc_id, tf FROM postings WHERE tag IN (${marks})`).bind(...tags).all()).results;
  }

  // ---------------------------------------------------------------- 胶囊 / 授权
  async putCapsules(rows) {
    const stmts = rows.map((r) => this.db.prepare(
      "INSERT INTO capsules (doc_id, user_, capsule, created_at) VALUES (?, ?, ?, ?) " +
      "ON CONFLICT(doc_id, user_) DO UPDATE SET capsule=excluded.capsule")
      .bind(r.doc_id, r.user, JSON.stringify(r.capsule), Date.now() / 1000));
    for (let i = 0; i < stmts.length; i += 60) await this.db.batch(stmts.slice(i, i + 60));
  }

  async getCapsule(docId, user) {
    const row = await this.db.prepare(
      "SELECT capsule FROM capsules WHERE doc_id = ? AND user_ = ?").bind(docId, user).first();
    return row ? JSON.parse(row.capsule) : null;
  }

  async keyring() {
    const rows = (await this.db.prepare(
      "SELECT doc_id, user_, capsule FROM capsules").all()).results;
    const out = { v: 1, capsules: {} };
    for (const r of rows) {
      (out.capsules[r.doc_id] ||= {})[r.user_] = JSON.parse(r.capsule);
    }
    return out;
  }

  async dropCapsule(docId, user) {
    const res = await this.db.prepare(
      "DELETE FROM capsules WHERE doc_id = ? AND user_ = ?").bind(docId, user).run();
    return res.meta.changes > 0;
  }

  async grant(owner, user, docIds) {
    await this.db.prepare(
      "INSERT INTO grants (owner, user_, doc_ids, at) VALUES (?, ?, ?, ?) " +
      "ON CONFLICT(owner, user_) DO UPDATE SET doc_ids=excluded.doc_ids, at=excluded.at")
      .bind(owner, user, docIds ? JSON.stringify(docIds) : null, Date.now() / 1000).run();
  }

  async revokeGrant(owner, user) {
    await this.db.prepare("DELETE FROM grants WHERE owner = ? AND user_ = ?")
      .bind(owner, user).run();
  }

  async listGrants(owner) {
    return (await this.db.prepare(
      "SELECT owner, user_, doc_ids, at FROM grants WHERE owner = ? ORDER BY at DESC")
      .bind(owner).all()).results;
  }

  /** hasAccess：粗粒度开关，细粒度由胶囊决定。 */
  async hasAccess(owner, user) {
    if (!owner || !user) return false;
    const row = await this.db.prepare(
      "SELECT 1 AS ok FROM grants WHERE owner = ? AND user_ = ?").bind(owner, user).first();
    return Boolean(row);
  }

  // ---------------------------------------------------------------- 审计
  async audit({ actor, action, target, ok = true, detail = "" }) {
    await this.db.prepare(
      "INSERT INTO audit (at, actor, action, target, ok, detail) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(Date.now() / 1000, actor || null, action, target || null, ok ? 1 : 0, detail || null)
      .run();
  }

  async auditTail(limit = 40) {
    return (await this.db.prepare(
      "SELECT id, at, actor, action, target, ok, detail FROM audit ORDER BY id DESC LIMIT ?")
      .bind(limit).all()).results;
  }

  // ---------------------------------------------------------------- 账本
  async blocks(limit = 20) {
    return (await this.db.prepare(
      "SELECT height, hash, prev_hash, timestamp, state_root, nonce, tx_ids " +
      "FROM blocks ORDER BY height DESC LIMIT ?").bind(limit).all()).results;
  }

  async txs(limit = 30) {
    return (await this.db.prepare(
      "SELECT tx_id, block_height, sender, method, args, success, error, events, ts " +
      "FROM txs ORDER BY ts DESC LIMIT ?").bind(limit).all()).results;
  }
}
