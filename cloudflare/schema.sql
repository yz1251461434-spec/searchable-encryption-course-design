-- 云端数据库（Cloudflare D1 / SQLite 方言）
-- 表结构逐列对齐 webapp/db.py 的 CLOUD_SCHEMA，只做了一处改动：
-- 密文 blob 从 BLOB 改为 base64 TEXT —— D1 的 BLOB 绑定在 JS/Python 两侧
-- 支持不一致，转成文本更稳，体积涨 33%（12 篇语料约 10 KB，可忽略）。
--
-- 客户端私钥、DEK、明文永不进入这些表，这是"云端零知识"的落点。

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 密文文档：只存密文与元信息，云端解不开
CREATE TABLE IF NOT EXISTS documents (
    doc_id     TEXT PRIMARY KEY,       -- 文档假名（HMAC(k_docid, 文件名)）
    filename   TEXT NOT NULL,          -- 展示用文件名（不含内容）
    size       INTEGER NOT NULL,       -- 密文字节数
    kem        INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    blob       TEXT NOT NULL           -- base64(nonce || ct || tag)
);
CREATE INDEX IF NOT EXISTS idx_documents_created ON documents(created_at DESC);

-- 加密倒排索引：一行一个 tag
CREATE TABLE IF NOT EXISTS index_entries (
    tag       TEXT PRIMARY KEY,        -- HMAC(K_epoch, "kw:" || 归一化词)[:16]
    epoch     INTEGER NOT NULL,        -- 该 tag 属于第几代索引（前向安全）
    df        INTEGER NOT NULL,        -- 文档频率
    list_hash TEXT NOT NULL,           -- H(倒排列表)，绑定 (tag, [(docId, tf)])
    leaf      TEXT NOT NULL            -- Merkle 叶子
);
CREATE INDEX IF NOT EXISTS idx_entries_epoch ON index_entries(epoch);

CREATE TABLE IF NOT EXISTS postings (
    tag    TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    tf     INTEGER NOT NULL,
    PRIMARY KEY (tag, doc_id)
);
CREATE INDEX IF NOT EXISTS idx_postings_doc ON postings(doc_id);

CREATE TABLE IF NOT EXISTS index_docs (
    doc_id TEXT PRIMARY KEY,
    docno  INTEGER NOT NULL
);

-- 密钥胶囊：docId × user → ECIES(pk_u, DEK)。云端只有密文形态的 DEK
CREATE TABLE IF NOT EXISTS capsules (
    doc_id     TEXT NOT NULL,
    user_      TEXT NOT NULL,          -- user 是 D1 保留字，加下划线
    capsule    TEXT NOT NULL,          -- JSON
    created_at REAL NOT NULL,
    PRIMARY KEY (doc_id, user_)
);
CREATE INDEX IF NOT EXISTS idx_capsules_user ON capsules(user_);

-- 账本
CREATE TABLE IF NOT EXISTS blocks (
    height     INTEGER PRIMARY KEY,
    hash       TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    timestamp  REAL NOT NULL,
    state_root TEXT NOT NULL,
    nonce      INTEGER NOT NULL,
    tx_ids     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS txs (
    tx_id        TEXT PRIMARY KEY,
    block_height INTEGER,
    sender       TEXT,
    method       TEXT,
    args         TEXT,
    success      INTEGER,
    error        TEXT,
    events       TEXT,
    ts           REAL
);
CREATE INDEX IF NOT EXISTS idx_txs_block ON txs(block_height);

CREATE TABLE IF NOT EXISTS accounts (
    address    TEXT PRIMARY KEY,
    nonce      INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

-- 审计：每次检索/拒绝/授权都留痕，按时间倒序展示
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     REAL NOT NULL,
    actor  TEXT,
    action TEXT NOT NULL,              -- search / search_denied / ingest / grant / revoke
    target TEXT,
    ok     INTEGER NOT NULL DEFAULT 1,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at DESC);

-- 粗粒度授权（链上表的镜像，供 hasAccess 查询）
CREATE TABLE IF NOT EXISTS grants (
    owner   TEXT NOT NULL,
    user_   TEXT NOT NULL,
    doc_ids TEXT,                      -- NULL = 全部文档
    at      REAL NOT NULL,
    PRIMARY KEY (owner, user_)
);
