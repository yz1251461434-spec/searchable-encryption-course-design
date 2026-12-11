"""SQLite 访问层：云端库与客户端库严格分离。

两套库文件是"信任边界"的物理体现：

    runtime/webapp/cloud.db   云端：密文、加密索引、胶囊、账本、审计
                             —— 里面**没有任何明文**，也**没有任何私钥**
    runtime/webapp/client.db  客户端：主密钥、DEK、用户 KEM 私钥、
                             明文源文档（拥有者自己的底稿）、授权记录

把 cloud.db 单独拷给老师看，就能直观证明"云只拿到密文"。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from se.config import RUNTIME_DIR

WEBAPP_DIR = Path(__file__).resolve().parent
DATA_DIR = RUNTIME_DIR / "webapp"
CLOUD_DB = DATA_DIR / "cloud.db"
CLIENT_DB = DATA_DIR / "client.db"

_lock = threading.RLock()

CLOUD_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS documents (
    doc_id     TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    kem        INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    blob       BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS index_entries (
    tag       TEXT PRIMARY KEY,
    epoch     INTEGER NOT NULL,
    df        INTEGER NOT NULL,
    list_hash TEXT NOT NULL,
    leaf      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS postings (
    tag    TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    tf     INTEGER NOT NULL,
    PRIMARY KEY (tag, doc_id)
);

CREATE TABLE IF NOT EXISTS index_docs (
    doc_id TEXT PRIMARY KEY,
    docno  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capsules (
    doc_id    TEXT NOT NULL,
    user      TEXT NOT NULL,
    capsule   TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (doc_id, user)
);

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

CREATE TABLE IF NOT EXISTS accounts (
    address    TEXT PRIMARY KEY,
    nonce      INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     REAL NOT NULL,
    actor  TEXT,
    action TEXT NOT NULL,
    target TEXT,
    ok     INTEGER NOT NULL DEFAULT 1,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_postings_doc ON postings(doc_id);
CREATE INDEX IF NOT EXISTS idx_capsules_user ON capsules(user);
"""

CLIENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS keys (
    id   TEXT PRIMARY KEY,
    json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents_plain (
    doc_id     TEXT PRIMARY KEY,
    filename   TEXT NOT NULL UNIQUE,
    text       TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    address   TEXT PRIMARY KEY,
    name      TEXT,
    kem_pub   TEXT,
    chain_key TEXT,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS grants (
    owner      TEXT NOT NULL,
    user       TEXT NOT NULL,
    doc_ids    TEXT,
    granted_at REAL,
    revoked_at REAL
);

CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     REAL NOT NULL,
    actor  TEXT,
    action TEXT NOT NULL,
    target TEXT,
    ok     INTEGER NOT NULL DEFAULT 1,
    detail TEXT
);
"""


class DB:
    """薄封装：一个连接 + 一个写锁，够本地演示用。

    注意 WAL 模式下多进程可同时读；本工程云端与客户端各自持有自己的库，
    不存在跨进程写同一文件的情况。
    """

    def __init__(self, path: str | Path, schema: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with _lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(schema)
            self.conn.commit()

    # ---------------------------------------------------------- 基础
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with _lock:
            cur = self.conn.execute(sql, tuple(params))
            self.conn.commit()
            return cur

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with _lock:
            self.conn.executemany(sql, [tuple(r) for r in rows])
            self.conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with _lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: Iterable[Any] = (), default=None):
        row = self.one(sql, params)
        return row[0] if row else default

    # ---------------------------------------------------------- meta
    def meta_get(self, key: str, default=None):
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return row["value"]

    def meta_set(self, key: str, value) -> None:
        self.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value, ensure_ascii=False)),
        )

    def audit(self, action: str, *, actor: str = "", target: str = "",
              ok: bool = True, detail: str = "") -> None:
        import time
        self.execute(
            "INSERT INTO audit(at,actor,action,target,ok,detail) VALUES(?,?,?,?,?,?)",
            (time.time(), actor, action, target, 1 if ok else 0, detail),
        )

    def audit_rows(self, limit: int = 100) -> list[dict]:
        rows = self.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.conn.close()


def open_cloud(path: str | Path | None = None) -> DB:
    return DB(path or CLOUD_DB, CLOUD_SCHEMA)


def open_client(path: str | Path | None = None) -> DB:
    return DB(path or CLIENT_DB, CLIENT_SCHEMA)
