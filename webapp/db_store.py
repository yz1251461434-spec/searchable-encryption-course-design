"""把云服务器与模拟链的"落地层"从 JSON 文件换成 SQLite。

关键约束：**协议与密码学逻辑一行不改**。
CloudServer 的检索（epoch 校验、链上授权、Merkle 证明打包）与 SimChain 的
签名校验/PoW/状态根全部继承自原实现，这里只重写落盘方法：

    CloudServer 的  put_index / get_index / put_document / get_document
                    manifest / put_keyring / get_keyring
    SimChain 的     _save / _load

因此 CLI（demo.py）与 Web 应用跑的是同一套协议，结果可互相校验。
"""

from __future__ import annotations

import base64
import json
import time
from typing import Dict, List

from se.chain.sim_chain import SimChain
from se.cloud import CloudServer
from se.index.compression import compress_payload, decompress_payload, pack_posting


# ---------------------------------------------------------------- 云端
class DBCloud(CloudServer):
    """DB 版云服务器：所有状态落 cloud.db，不再有任何 JSON 文件。"""

    def __init__(self, db, chain=None, owner_address: str | None = None,
                 name: str = "cloud-01", compress: bool = True):
        self.db = db
        self.chain = chain
        self.owner_address = owner_address
        self.name = name
        self.compress = compress
        self.stats = {"queries": 0, "docs_returned": 0, "denied": 0, "index_bytes": 0,
                      "uploads": 0, "downloads": 0}
        self.index_sizes = {"raw": 0, "stored": 0}
        row = db.one("SELECT SUM(LENGTH(blob)) AS s FROM documents")
        self.stats["index_bytes"] = int(row["s"] or 0) if row else 0

    # ---------------- 索引 ----------------
    def put_index(self, payload: dict, compress: bool | None = None) -> None:
        do_compress = self.compress if compress is None else compress
        raw = json.dumps(payload, ensure_ascii=False)
        stored = json.dumps(compress_payload(payload) if do_compress else payload,
                            ensure_ascii=False)
        self.index_sizes = {"raw": len(raw.encode("utf-8")),
                            "stored": len(stored.encode("utf-8"))}
        self.stats["index_bytes"] = self.index_sizes["stored"]

        db = self.db
        # 上一版留作快照，供"还原被篡改的索引"使用
        prev = db.meta_get("index_json")
        if prev:
            db.meta_set("index_prev_json", prev)
        db.meta_set("index_json", stored)
        db.meta_set("compressed", bool(do_compress))

        # 倒排明细表：给页面点开看"这个词命中了哪些文档"。
        # 它是派生视图，重建失败不影响正确性（get_index 只读 index_json）。
        db.execute("DELETE FROM index_entries")
        db.execute("DELETE FROM postings")
        db.execute("DELETE FROM index_docs")
        docnos = payload.get("docno") or {}
        entries = payload.get("entries", {})
        entry_rows, posting_rows = [], []
        epoch = int(payload.get("epoch", 0))
        for tag, entry in entries.items():
            entry_rows.append((tag, epoch, int(entry.get("df", 0)),
                               entry.get("list_hash", ""), entry.get("leaf", "")))
            for doc_id, tf in (entry.get("docs") or {}).items():
                posting_rows.append((tag, doc_id, int(tf)))
                docnos.setdefault(doc_id, len(docnos))
        db.executemany("INSERT INTO index_entries(tag,epoch,df,list_hash,leaf) "
                       "VALUES(?,?,?,?,?)", entry_rows)
        db.executemany("INSERT INTO postings(tag,doc_id,tf) VALUES(?,?,?)", posting_rows)
        db.executemany("INSERT INTO index_docs(doc_id,docno) VALUES(?,?)",
                       [(d, int(n)) for d, n in docnos.items()])
        db.meta_set("index_meta", {
            "root": payload.get("root"),
            "version": payload.get("version"),
            "epoch": epoch,
            "meta": payload.get("meta", {}),
            "raw_bytes": self.index_sizes["raw"],
            "stored_bytes": self.index_sizes["stored"],
        })

    def get_index(self) -> dict:
        stored = self.db.meta_get("index_json")
        if not stored:
            raise FileNotFoundError("云服务器上还没有索引，请先由数据拥有者上传")
        payload = json.loads(stored) if isinstance(stored, str) else stored
        if payload.get("compressed") or self.db.meta_get("compressed"):
            return decompress_payload(payload)
        return payload

    def restore_index(self) -> None:
        prev = self.db.meta_get("index_prev_json")
        if not prev:
            raise RuntimeError("没有可还原的索引快照")
        cur = self.db.meta_get("index_json")
        self.db.meta_set("index_json", prev)
        self.db.meta_set("index_prev_json", cur)

    # ---------------- 文档 ----------------
    def put_document(self, doc_id: str, blob: bytes, size: int | None = None,
                     kem: bool = False) -> None:
        now = time.time()
        self.db.execute(
            "INSERT INTO documents(doc_id,size,kem,created_at,updated_at,blob) "
            "VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(doc_id) DO UPDATE SET size=excluded.size, kem=excluded.kem, "
            "updated_at=excluded.updated_at, blob=excluded.blob",
            (doc_id, size if size is not None else len(blob), 1 if kem else 0,
             now, now, blob))
        self.stats["uploads"] += 1

    def get_document(self, doc_id: str) -> bytes:
        row = self.db.one("SELECT blob FROM documents WHERE doc_id=?", (doc_id,))
        if row is None:
            raise FileNotFoundError(f"文档 {doc_id} 不存在")
        self.stats["downloads"] += 1
        return bytes(row["blob"])

    def delete_document(self, doc_id: str) -> bool:
        cur = self.db.execute("DELETE FROM documents WHERE doc_id=?", (doc_id,))
        self.db.execute("DELETE FROM capsules WHERE doc_id=?", (doc_id,))
        return cur.rowcount > 0

    def manifest(self) -> Dict[str, dict]:
        rows = self.db.query("SELECT doc_id,size,kem,created_at,updated_at FROM documents")
        return {r["doc_id"]: {"size": r["size"], "kem": bool(r["kem"]),
                              "stored_at": r["created_at"], "updated_at": r["updated_at"]}
                for r in rows}

    def is_kem_document(self, doc_id: str) -> bool:
        row = self.db.one("SELECT kem FROM documents WHERE doc_id=?", (doc_id,))
        return bool(row["kem"]) if row else False

    # ---------------- 胶囊（KEM） ----------------
    def put_keyring(self, bundle: dict) -> None:
        db = self.db
        db.execute("DELETE FROM capsules")
        rows = []
        now = time.time()
        for doc_id, entries in (bundle.get("capsules") or {}).items():
            for user, capsule in entries.items():
                rows.append((doc_id, user,
                             capsule if isinstance(capsule, str)
                             else json.dumps(capsule, ensure_ascii=False),
                             now))
        db.executemany("INSERT INTO capsules(doc_id,user,capsule,created_at) "
                       "VALUES(?,?,?,?)", rows)

    def get_keyring(self) -> dict:
        bundle: dict = {"v": 1, "capsules": {}}
        for r in self.db.query("SELECT doc_id,user,capsule FROM capsules"):
            try:
                cap = json.loads(r["capsule"])
            except (json.JSONDecodeError, TypeError):
                cap = r["capsule"]
            bundle["capsules"].setdefault(r["doc_id"], {})[r["user"]] = cap
        return bundle

    # ---------------- 明细视图（给页面用） ----------------
    def entry_detail(self, tag: str) -> dict | None:
        """返回某 tag 的倒排明细：df、压缩后字节、命中文档（doc_id 假名）。"""
        row = self.db.one("SELECT * FROM index_entries WHERE tag=?", (tag,))
        if row is None:
            return None
        docs = [dict(r) for r in self.db.query(
            "SELECT doc_id,tf FROM postings WHERE tag=? ORDER BY tf DESC", (tag,))]
        return {"tag": tag, "df": row["df"], "epoch": row["epoch"],
                "list_hash": row["list_hash"], "leaf": row["leaf"], "docs": docs}

    def keyword_sample(self, limit: int = 20) -> List[dict]:
        rows = self.db.query(
            "SELECT tag, df, epoch FROM index_entries ORDER BY df DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    # ---------------- 恶意云模拟（教学用） ----------------
    def tamper_drop_posting(self, doc_id: str) -> int:
        """删掉某文档在所有倒排列表中的出现，但**不更新** leaf/list_hash。"""
        payload = self.get_index()
        touched = 0
        for entry in payload["entries"].values():
            if doc_id in entry.get("docs", {}):
                del entry["docs"][doc_id]
                touched += 1
        self._store_payload_raw(payload)
        self.db.audit("tamper_drop_posting", actor=self.name, target=doc_id,
                      ok=False, detail=f"影响 {touched} 条倒排")
        return touched

    def tamper_forge_index(self, other_payload: dict) -> None:
        self._store_payload_raw(other_payload)
        self.db.audit("tamper_forge_index", actor=self.name, ok=False)

    def _store_payload_raw(self, payload: dict) -> None:
        """原样写回（不重算任何摘要），这样才能制造出"可被检出"的篡改。"""
        stored = json.dumps(compress_payload(payload) if self.compress else payload,
                            ensure_ascii=False)
        self.db.meta_set("index_json", stored)
        self.db.meta_set("compressed", bool(self.compress))
        self.index_sizes = {"raw": len(json.dumps(payload, ensure_ascii=False).encode()),
                            "stored": len(stored.encode())}

    # ---------------- 统计 ----------------
    def summary(self) -> dict:
        docs = self.db.scalar("SELECT COUNT(*) FROM documents", default=0)
        entries = self.db.scalar("SELECT COUNT(*) FROM index_entries", default=0)
        postings = self.db.scalar("SELECT COUNT(*) FROM postings", default=0)
        caps = self.db.scalar("SELECT COUNT(*) FROM capsules", default=0)
        meta = self.db.meta_get("index_meta", {}) or {}
        return {"documents": docs, "keyword_entries": entries, "postings": postings,
                "capsules": caps, "index": meta,
                "index_bytes": {"raw": meta.get("raw_bytes", 0),
                                "stored": meta.get("stored_bytes", 0)},
                "stats": self.stats}


# ---------------------------------------------------------------- 链
class DBChain(SimChain):
    """账本落库的模拟链：签名/共识逻辑不变，只换 _save/_load。"""

    def __init__(self, db, difficulty: int = 1):
        self.db = db
        super().__init__(path=None, difficulty=difficulty, autosave=False)
        saved = db.meta_get("chain")
        if saved:
            self.difficulty = int(saved.get("difficulty", self.difficulty))
            self.blocks = saved["blocks"]
            self.accounts = saved["accounts"]
            self.txs = saved["txs"]
            self.state = saved["state"]
        else:
            self._save()

    def _save(self) -> None:
        db = self.db
        db.meta_set("chain", {"difficulty": self.difficulty, "blocks": self.blocks,
                              "accounts": self.accounts, "txs": self.txs,
                              "state": self.state})
        db.execute("DELETE FROM blocks")
        db.executemany(
            "INSERT INTO blocks(height,hash,prev_hash,timestamp,state_root,nonce,tx_ids) "
            "VALUES(?,?,?,?,?,?,?)",
            [(b["height"], b["hash"], b["prev_hash"], b["timestamp"], b["state_root"],
              b["nonce"], json.dumps(b.get("tx_ids", []))) for b in self.blocks])
        db.execute("DELETE FROM txs")
        rows = []
        height_of = {}
        for blk in self.blocks:
            for tid in blk.get("tx_ids", []):
                height_of[tid] = blk["height"]
        for tid, tx in self.txs.items():
            rows.append((tid, height_of.get(tid), tx.get("from"), tx.get("method"),
                         json.dumps(tx.get("args", {}), ensure_ascii=False),
                         1 if tx.get("status") == "success" else 0,
                         tx.get("error", ""),
                         json.dumps(tx.get("events", []) if isinstance(tx.get("events"), list)
                                    else [], ensure_ascii=False),
                         tx.get("ts")))
        db.executemany(
            "INSERT INTO txs(tx_id,block_height,sender,method,args,success,error,events,ts) "
            "VALUES(?,?,?,?,?,?,?,?,?)", rows)
        db.execute("DELETE FROM accounts")
        db.executemany("INSERT INTO accounts(address,nonce,created_at) VALUES(?,?,?)",
                       [(a, v.get("nonce", 0), v.get("created", 0))
                        for a, v in self.accounts.items()])

    def ledger(self) -> dict:
        blocks = [dict(b) for b in self.blocks]
        txs = [dict(r) for r in self.db.query(
            "SELECT * FROM txs ORDER BY block_height DESC, ts DESC")]
        return {"height": self.height, "blocks": blocks, "txs": txs,
                "verify": self.verify_chain(),
                "stats": self.call("stats") if hasattr(self, "call") else {}}

    def decode_blob(self, doc_id: str) -> str:
        return base64.b64encode(self.get_document(doc_id)).decode()
