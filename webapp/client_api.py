"""客户端服务（端口 5101）：**持有全部密钥**，做分词、扩展、陷门、验证与解密。

它与云端服务是两个独立进程，之间只有 HTTP。因此：

    - 云端永远收不到明文查询词，只收到 HMAC 后的 tag（陷门）；
    - 云端永远收不到私钥，只收到公钥加密出来的 capsule；
    - 浏览器里看到的明文，是本地解密出来的，云端没有参与。

    python -X utf8 -m webapp.client_api
"""

from __future__ import annotations

import json
from dataclasses import replace
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from se.chain.sim_chain import ChainClient                        # noqa: E402
from se.config import CORPUS_DIR, Settings                        # noqa: E402
from se.crypto.ecdsa import KeyPair                               # noqa: E402
from se.expansion.pipeline import ExpansionPipeline               # noqa: E402
from se.index.inverted_index import EncryptedInvertedIndex, doc_pseudonym, epoch_key  # noqa: E402
from se.index.tokenizer import Tokenizer                          # noqa: E402
from se.kem import DocKeyring                                     # noqa: E402
from se.keys import MasterKey, UserKeyBundle                      # noqa: E402
from se.owner import DataOwner, DocRecord                         # noqa: E402
from se.user import DataUser                                      # noqa: E402
from webapp import db as store                                    # noqa: E402
from webapp.http_adapters import HttpChainClient, HttpCloud       # noqa: E402
from webapp.httpkit import Router, serve                          # noqa: E402

CLOUD_BASE = "http://127.0.0.1:5100"
DATA = store.DATA_DIR
KEYS = DATA / "keys"
MODELS = DATA / "models"
STATIC = Path(__file__).resolve().parent / "static"
SETTINGS = Settings()

cdb = store.open_client()
router = Router()


# ---------------------------------------------------------------- 客户端状态
class Vault:
    """把 DataOwner/DataUser 需要的一切从 client.db 复原出来。

    设计取舍：**不做长期驻留的内存状态**，每次按需重建并缓存，签名变化即失效。
    这样进程重启、文档增删改都不会出现"内存里还是旧索引"的诡异问题。
    """

    def __init__(self, db):
        self.db = db
        self.cloud = HttpCloud(CLOUD_BASE)
        self.chain = HttpChainClient(CLOUD_BASE)
        self.tokenizer = Tokenizer()
        self.model_path = MODELS / "cooc.json"
        self._owner = None
        self._sig = None
        self.master = self._load_master()
        self.owner_address = self._owner_address()

    # ---------------- 密钥 ----------------
    def _load_master(self) -> MasterKey:
        row = self.db.one("SELECT json FROM keys WHERE id='master'")
        if row:
            return MasterKey.from_dict(json.loads(row["json"]))
        master = MasterKey.generate()
        self.db.execute("INSERT INTO keys(id,json) VALUES('master',?)",
                        (json.dumps(master.to_dict()),))
        self.db.audit("generate_master_key", actor="owner")
        return master

    def _owner_address(self) -> str:
        # 链上地址由主密钥确定性派生，不需要访问云/链即可得到
        return KeyPair(self.master.chain_seed("owner")).address

    def key_json(self, key_id: str) -> dict | None:
        row = self.db.one("SELECT json FROM keys WHERE id=?", (key_id,))
        return json.loads(row["json"]) if row else None

    def put_key(self, key_id: str, data: dict) -> None:
        self.db.execute("INSERT INTO keys(id,json) VALUES(?,?) "
                        "ON CONFLICT(id) DO UPDATE SET json=excluded.json",
                        (key_id, json.dumps(data, ensure_ascii=False)))

    def pipeline(self) -> ExpansionPipeline:
        return ExpansionPipeline.default(
            self.model_path, top_k=SETTINGS.expansion_top_k,
            min_weight=SETTINGS.expansion_min_weight,
            use_llm=False, vocabulary=self.tokenizer.lexicon)

    # ---------------- 拥有者 ----------------
    def owner(self) -> DataOwner:
        meta = self.cloud.index_meta() or {}
        sig_row = self.db.one(
            "SELECT COUNT(*) AS n, COALESCE(MAX(updated_at),0) AS t FROM documents_plain")
        sig = (sig_row["n"], round(float(sig_row["t"]), 3),
               meta.get("version"), meta.get("epoch"))
        if self._owner is not None and self._sig == sig:
            return self._owner

        o = DataOwner(self.cloud, self.master, chain=self.chain, settings=SETTINGS,
                      tokenizer=self.tokenizer, name="owner", keys_dir=KEYS)
        o.epoch = int(meta.get("epoch", 0))
        o.index = EncryptedInvertedIndex(epoch_key(self.master.k_idx, o.epoch),
                                        version=int(meta.get("version", 1)),
                                        epoch=o.epoch)
        for row in self.db.query("SELECT * FROM documents_plain ORDER BY doc_id"):
            doc_id = doc_pseudonym(self.master.k_docid, row["filename"])
            tf = self.tokenizer.term_freq(row["text"])
            o.index.add_document(doc_id, tf)
            o._tf[doc_id] = tf
            o._docs_text[doc_id] = row["text"]
            o.records.append(DocRecord(doc_id=doc_id, filename=row["filename"],
                                       size=len(row["text"].encode("utf-8")),
                                       terms=len(tf)))
            o.manifest[doc_id] = row["filename"]
        o._texts = list(o._docs_text.values())

        ring = self.key_json("keyring")
        if ring:
            o.keyring = DocKeyring.from_dict(ring)
        for grant in self.db.query(
            "SELECT g.user,g.doc_ids,u.kem_pub FROM grants g JOIN users u ON u.address=g.user "
            "WHERE g.owner=? AND g.revoked_at IS NULL ORDER BY g.rowid", (self.owner_address,)
        ):
            if grant["kem_pub"]:
                address = grant["user"]
                o.kem_users[address] = grant["kem_pub"]
                o.kem_scopes[address] = (None if grant["doc_ids"] is None
                                         else set(json.loads(grant["doc_ids"])))
        o.finalized = True
        self._owner, self._sig = o, sig
        return o

    def invalidate(self) -> None:
        self._owner, self._sig = None, None

    # ---------------- 使用者 ----------------
    def users(self) -> list[dict]:
        return [dict(r) for r in self.db.query(
            "SELECT address,name,kem_pub,created_at FROM users ORDER BY created_at")]

    def create_user(self, name: str) -> dict:
        sign_kp, kem_kp = KeyPair(), KeyPair()
        self.put_key(f"sign/{sign_kp.address}",
                     {"priv": sign_kp.priv_hex, "address": sign_kp.address})
        self.put_key(f"kem/{sign_kp.address}",
                     {"priv": kem_kp.priv_hex, "pub": kem_kp.pub_hex})
        self.db.execute(
            "INSERT INTO users(address,name,kem_pub,chain_key,created_at) VALUES(?,?,?,?,?)",
            (sign_kp.address, name, kem_kp.pub_hex,
             json.dumps({"priv": sign_kp.priv_hex}), time.time()))
        self.db.audit("create_user", actor="owner", target=sign_kp.address, detail=name)
        return {"address": sign_kp.address, "name": name, "kem_pub": kem_kp.pub_hex}

    def user(self, address: str) -> DataUser:
        row = self.db.one("SELECT * FROM users WHERE address=?", (address,))
        if row is None:
            raise KeyError(f"不存在的用户：{address}")
        bundle_json = self.key_json("user_keys")
        if not bundle_json:
            raise RuntimeError("尚未下发检索密钥，请先上传文档")
        u = DataUser(keys=UserKeyBundle.from_dict(bundle_json), cloud=self.cloud,
                     chain=self.chain, settings=SETTINGS, tokenizer=self.tokenizer,
                     pipeline=self.pipeline(), name=row["name"] or address[:8])
        u.address = address
        kem = self.key_json(f"kem/{address}") or {}
        u.kem_priv, u.kem_pub = kem.get("priv"), kem.get("pub")
        sign = self.key_json(f"sign/{address}") or {}
        if sign.get("priv"):
            u.client = ChainClient(self.chain, KeyPair.from_hex(sign["priv"]))
        return u

    # ---------------- 落库 ----------------
    def persist(self, info: dict, docs: list[dict] | None = None) -> None:
        """finalize() 之后把新密钥、模型、代次写回 client.db。"""
        if self._owner is not None:
            self.put_key("keyring", self._owner.keyring.to_dict())
        keys_file = Path(info.get("user_keys") or (KEYS / "user_keys.json"))
        if keys_file.exists():
            self.put_key("user_keys", json.loads(keys_file.read_text(encoding="utf-8")))
        self.db.meta_set("epoch", info.get("epoch", 0))
        self.db.meta_set("version", info.get("version", 1))
        self.db.meta_set("root", info.get("root"))
        if info.get("expansion_model"):
            self.db.meta_set("model", info["expansion_model"])
        for rec in docs or []:
            self.db.execute(
                "INSERT INTO documents_plain(doc_id,filename,text,updated_at) "
                "VALUES(?,?,?,?) ON CONFLICT(doc_id) DO UPDATE SET filename=excluded.filename",
                (rec["doc_id"], rec["filename"], rec.get("_text", ""), time.time()))
        self.invalidate()


vault = Vault(cdb)


def wait_cloud(retries: int = 40) -> None:
    for _ in range(retries):
        try:
            vault.cloud.summary()
            return
        except Exception:                       # noqa: BLE001
            time.sleep(0.25)
    raise SystemExit("云端服务未就绪，请先启动 webapp.cloud_api")


# ---------------------------------------------------------------- 会话与文档
def doc_rows() -> list[dict]:
    out = []
    for row in cdb.query("SELECT * FROM documents_plain ORDER BY filename"):
        out.append({"doc_id": row["doc_id"], "filename": row["filename"],
                    "size": len(row["text"].encode("utf-8")),
                    "terms": len(vault.tokenizer.term_freq(row["text"]))})
    return out


@router.get("/api/health")
def health(req):
    return {"ok": True, "role": "client", "owner": vault.owner_address,
            "documents": cdb.scalar("SELECT COUNT(*) FROM documents_plain", default=0),
            "users": cdb.scalar("SELECT COUNT(*) FROM users", default=0),
            "cloud": vault.cloud.base}


@router.get("/api/session")
def session(req):
    cloud = vault.cloud.summary()
    meta = cloud.get("index") or {}
    return {
        "owner": vault.owner_address,
        "epoch": int(meta.get("epoch", 0)),
        "version": int(meta.get("version", 1)),
        "root": meta.get("root"),
        "documents": doc_rows(),
        "users": vault.users(),
        "cloud": {"documents": cloud.get("documents"),
                  "keyword_entries": cloud.get("keyword_entries"),
                  "postings": cloud.get("postings"),
                  "capsules": cloud.get("capsules"),
                  "index_bytes": cloud.get("index_bytes"),
                  "chain_height": cloud.get("chain_height")},
        "settings": {"kem_enabled": SETTINGS.kem_enabled,
                     "forward_secure": SETTINGS.forward_secure,
                     "onchain_mode": SETTINGS.onchain_mode,
                     "index_compress": SETTINGS.index_compress,
                     "expansion_enabled": SETTINGS.expansion_enabled},
    }


@router.get("/api/pipeline")
def pipeline_spec(req):
    """页面「过程可视化」的数据源：步骤定义 + 每一步正在跑的真实源码。"""
    from webapp.pipeline import describe
    return describe(req.q("flow") or "search")


@router.get(r"/api/docs/(?P<doc_id>[0-9a-f]+)")
def doc_text(req, doc_id: str):
    row = cdb.one("SELECT * FROM documents_plain WHERE doc_id=?", (doc_id,))
    if row is None:
        raise KeyError("文档不存在")
    return {"doc_id": doc_id, "filename": row["filename"], "text": row["text"]}


@router.post("/api/docs")
def add_doc(req):
    body = req.json
    filename, text = body.get("filename", "").strip(), body.get("text", "")
    if not filename or not text.strip():
        raise ValueError("文件名与正文都不能为空")
    if cdb.one("SELECT doc_id FROM documents_plain WHERE filename=?", (filename,)):
        raise ValueError("同名文件已存在，请使用编辑功能")
    text = text.strip() + "\n"
    o = vault.owner()
    o.finalized = False
    o.ingest_text(filename, text)                 # 加密 + 上传密文 + 加进索引
    o.epoch += 1                                  # 换代：更新索引密钥
    o.index.version += 1
    o._rebuild_index()
    info = o.finalize(model_path=vault.model_path, user_keys_path=KEYS / "user_keys.json",
                      manifest_path=KEYS / "owner_manifest.json")
    vault.persist(info, [{"doc_id": info["docs"][-1]["doc_id"], "filename": filename,
                          "_text": text}])
    cdb.audit("add_document", actor="owner", target=filename,
              detail=f"epoch={info['epoch']} root={info['root'][:12]}")
    return {"ok": True, "info": _brief(info), "documents": doc_rows()}


@router.put(r"/api/docs/(?P<doc_id>[0-9a-f]+)")
def update_doc(req, doc_id: str):
    row = cdb.one("SELECT * FROM documents_plain WHERE doc_id=?", (doc_id,))
    if row is None:
        raise KeyError("文档不存在")
    text = (req.json.get("text") or "").strip()
    if not text:
        raise ValueError("正文不能为空")
    text += "\n"
    o = vault.owner()
    info = o.update_document(row["filename"], text, model_path=vault.model_path,
                             user_keys_path=KEYS / "user_keys.json")
    vault.persist(info, [{"doc_id": doc_id, "filename": row["filename"], "_text": text}])
    cdb.execute("UPDATE documents_plain SET text=?, updated_at=? WHERE doc_id=?",
                (text, time.time(), doc_id))
    cdb.audit("update_document", actor="owner", target=row["filename"],
              detail=f"epoch={info['epoch']} root={info['root'][:12]}")
    return {"ok": True, "info": _brief(info), "documents": doc_rows()}


@router.delete(r"/api/docs/(?P<doc_id>[0-9a-f]+)")
def delete_doc(req, doc_id: str):
    row = cdb.one("SELECT * FROM documents_plain WHERE doc_id=?", (doc_id,))
    if row is None:
        raise KeyError("文档不存在")
    o = vault.owner()
    if len(o.records) <= 1:
        raise ValueError("至少保留一篇文档以生成索引")
    info = o.delete_document(row["filename"], model_path=vault.model_path,
                             user_keys_path=KEYS / "user_keys.json")
    vault.persist(info)
    cdb.execute("DELETE FROM documents_plain WHERE doc_id=?", (doc_id,))
    # A later upload using the same filename must not inherit a deleted selection.
    for grant in cdb.query("SELECT rowid AS rid,doc_ids FROM grants "
                           "WHERE revoked_at IS NULL AND doc_ids IS NOT NULL"):
        selected = json.loads(grant["doc_ids"])
        if doc_id in selected:
            cdb.execute("UPDATE grants SET doc_ids=? WHERE rowid=?",
                        (json.dumps([x for x in selected if x != doc_id]), grant["rid"]))
    cdb.audit("delete_document", actor="owner", target=row["filename"], ok=True,
              detail=f"删除后换代 epoch={info.get('epoch')}")
    return {"ok": True, "info": _brief(info), "documents": doc_rows()}


def _brief(info: dict) -> dict:
    return {k: info.get(k) for k in ("root", "version", "epoch", "doc_count",
                                     "keyword_count", "deleted", "updated")
            if k in info}


# ---------------------------------------------------------------- 检索
def _plan_groups(plan: list[dict]) -> list[dict]:
    """把扁平的候选列表还原成「原词 → 扩展词」分组，供页面展示。"""
    buckets: dict[str, list[str]] = {}
    for item in plan:
        base = item.get("base", "")
        term = item.get("term", "")
        if term and term not in buckets.setdefault(base, []):
            buckets[base].append(term)
    return [{"base": b, "candidates": t} for b, t in buckets.items()]


@router.post("/api/search")
def search(req):
    body = req.json
    query = (body.get("query") or "").strip()
    if not query:
        raise ValueError("查询词不能为空")
    address = body.get("user") or (vault.users()[0]["address"] if vault.users() else "")
    if not address:
        raise ValueError("还没有创建数据使用者")
    user = vault.user(address)
    enabled = body.get("expansion", SETTINGS.expansion_enabled)
    if type(enabled) is not bool:
        raise ValueError("expansion 必须是布尔值")
    budget = body.get("budget")
    rerank = body.get("rerank", False)
    user.settings = replace(user.settings, expansion_enabled=enabled)
    t0 = time.perf_counter()
    try:
        res = user.search(query, mode=body.get("mode"), limit=int(body.get("limit") or 5),
                          budget=budget if enabled else None, rerank=rerank if enabled else False)
    except PermissionError as exc:
        cdb.audit("search_denied", actor=address, target=query, ok=False, detail=str(exc))
        raise
    finally:
        elapsed = (time.perf_counter() - t0) * 1000

    docs = []
    for d in res["documents"]:
        docs.append({"doc_id": d["doc_id"], "filename": d["filename"],
                     "size": d["size"], "text": d["text"],
                     "match": res["ranking"].get(d["doc_id"]),
                     "cipher_bytes": d["cipher_bytes"], "cipher_sha256": d["cipher_sha256"]})
    denied = [{"doc_id": d, "filename": _name_of(d)} for d in res["denied_docs"]]
    payload = {
        "query": query,
        "user": address,
        "hits": len(res["bundle"]["hits"]),
        "documents": docs,
        "denied": denied,
        "groups": _plan_groups(res["plan"]),
        "expansion": enabled,
        "plan": res["plan"],
        "selection": res["selection"],
        "trapdoor": {"request_id": res["trapdoor"].get("request_id"),
                     "epoch": res["trapdoor"].get("epoch"),
                     "tags": res["trapdoor"].get("tags"),
                     "groups": res["trapdoor"].get("groups"),
                     "mode": res["trapdoor"].get("mode")},
        "verification": {
            "ok": res["verification"]["ok"],
            "reasons": res["verification"]["reasons"],
            "completeness": res["verification"]["completeness"],
            "entries_ok": res["verification"]["entries_ok"],
            "onchain_mode": res["verification"]["onchain_mode"],
            "root": res["verification"]["root"],
            "chain_root": res["verification"]["chain_root"],
            "receipt": _receipt(res["verification"]["chain_receipt"]),
        },
        "timing": res["timing"],
        "total_ms": round(elapsed, 1),
    }
    cdb.audit("search", actor=address, target=query, ok=res["verification"]["ok"],
              detail=f"命中 {payload['hits']}，解密 {len(docs)}，拒 {len(denied)}")
    return payload


def _receipt(receipt: dict | None) -> dict | None:
    if not receipt:
        return None
    return {k: receipt.get(k) for k in ("tx_id", "block_height", "success", "error",
                                        "events", "return")}


def _name_of(doc_id: str) -> str:
    row = cdb.one("SELECT filename FROM documents_plain WHERE doc_id=?", (doc_id,))
    return row["filename"] if row else doc_id[:12]


@router.get("/api/trapdoor")
def show_trapdoor(req):
    query = (req.q("query") or "").strip()
    if not query:
        raise ValueError("缺少 query")
    address = req.q("user") or (vault.users()[0]["address"] if vault.users() else "")
    user = vault.user(address)
    trap, plan = user.trapdoor_with_plan(query, req.q("mode"))
    return {"query": query, "trapdoor": trap, "groups": _plan_groups(plan)}


@router.get("/api/groups")
def groups(req):
    query = (req.q("query") or "").strip()
    if not query:
        raise ValueError("缺少 query")
    address = req.q("user") or (vault.users()[0]["address"] if vault.users() else "")
    user = vault.user(address)
    flat = []
    for group in user.expand_query(query):
        for cand in group["candidates"]:
            flat.append({**cand, "base": group["base"]})
    return {"query": query, "groups": _plan_groups(flat)}


# ---------------------------------------------------------------- 授权
@router.post("/api/users")
def new_user(req):
    name = (req.json.get("name") or "user").strip()
    info = vault.create_user(name)
    cdb.audit("create_user", actor="owner", target=info["address"], detail=name)
    return {"ok": True, "user": info, "users": vault.users()}


@router.post("/api/grant")
def grant(req):
    body = req.json
    address = body.get("user") or ""
    if not address:
        raise ValueError("缺少 user")
    doc_ids = body.get("doc_ids")
    if doc_ids is not None:
        doc_ids = [d for d in doc_ids if d]
    o = vault.owner()
    receipt = o.grant(address, _kem_pub(address), doc_ids)
    cdb.execute("UPDATE grants SET revoked_at=? WHERE user=? AND revoked_at IS NULL",
                (time.time(), address))
    vault.put_key("keyring", o.keyring.to_dict())
    cdb.execute("INSERT INTO grants(owner,user,doc_ids,granted_at) VALUES(?,?,?,?)",
                (vault.owner_address, address,
                 json.dumps(doc_ids) if doc_ids else None, time.time()))
    cdb.audit("grant", actor="owner", target=address,
              detail=f"封装 {receipt.get('wrapped_docs', 0)} 篇 / "
                     f"{receipt.get('scope', '')}")
    return {"ok": True, "receipt": receipt, "users": vault.users()}


@router.post("/api/revoke")
def revoke(req):
    address = req.json.get("user") or ""
    if not address:
        raise ValueError("缺少 user")
    o = vault.owner()
    receipt = o.revoke(address)
    vault.put_key("keyring", o.keyring.to_dict())
    cdb.execute("UPDATE grants SET revoked_at=? WHERE user=? AND revoked_at IS NULL",
                (time.time(), address))
    cdb.audit("revoke", actor="owner", target=address,
              detail=f"移除胶囊 {receipt.get('capsules_removed', 0)} 个")
    return {"ok": True, "receipt": receipt, "users": vault.users()}


def _kem_pub(address: str) -> str:
    row = cdb.one("SELECT kem_pub FROM users WHERE address=?", (address,))
    if row is None or not row["kem_pub"]:
        raise KeyError(f"用户 {address} 没有 KEM 公钥")
    return row["kem_pub"]


@router.get("/api/grants")
def list_grants(req):
    rows = [dict(r) for r in cdb.query(
        "SELECT * FROM grants ORDER BY granted_at DESC LIMIT 200")]
    caps = vault.cloud.keyring_stats()
    return {"items": rows, "capsules": caps}


# ---------------------------------------------------------------- 审计 / 代理
@router.get("/api/audit")
def audit(req):
    return {"client": cdb.audit_rows(req.qi("limit", 80))}


@router.get("/api/ledger")
def ledger(req):
    return vault.chain.ledger()


@router.get("/api/cloud/index")
def cloud_index(req):
    """给页面看"云端索引长什么样"：只有 tag 级别的元信息，没有明文关键词。"""
    return {"meta": vault.cloud.index_meta(), "sample": _sample_keywords()}


# ---------------------------------------------------------------- 数据库检视
def _describe(dbh, role: str) -> dict:
    """一张表一行：表名、列名、行数。就是 sqlite_master 的直读结果。"""
    tables = []
    for row in dbh.query("SELECT name FROM sqlite_master WHERE type='table' "
                         "AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        name = row["name"]
        tables.append({
            "name": name,
            "rows": dbh.scalar(f'SELECT COUNT(*) FROM "{name}"', default=0),
            "columns": [c["name"] for c in dbh.query(f'PRAGMA table_info("{name}")')],
        })
    path = Path(dbh.path)
    wal = Path(str(path) + "-wal")
    return {
        "role": role,
        "path": str(path),
        "bytes": path.stat().st_size if path.exists() else 0,
        "wal_bytes": wal.stat().st_size if wal.exists() else 0,
        "tables": tables,
    }


@router.get("/api/db/inspect")
def db_inspect(req):
    """两侧数据库的真实结构：客户端直读，云端由它自己上报（不越过信任边界）。"""
    from webapp import backup as backup_mod
    from webapp.http_adapters import _call

    local = _describe(cdb, "client")
    try:
        remote = _call(vault.cloud.base, "/api/db/tables", timeout=5)
    except Exception as exc:                                   # noqa: BLE001
        remote = {"role": "cloud", "error": str(exc), "tables": []}

    snaps = [{
        "name": s.name,
        "bytes": s.stat().st_size,
        "at": time.strftime("%Y-%m-%d %H:%M", time.localtime(s.stat().st_mtime)),
    } for s in backup_mod.list_snapshots()]

    return {
        "databases": [remote, local],
        "snapshots": snaps,
        "data_dir": str(DATA),
        "backup_dir": str(backup_mod.BACKUP_DIR),
        "keep": backup_mod.KEEP,
    }


@router.post("/api/db/backup")
def db_backup(req):
    """手动快照：服务在跑也能备，SQLite 自己合并 WAL。"""
    from webapp import backup as backup_mod
    path = backup_mod.snapshot(tag="manual")
    return {"ok": True, "file": path.name, "bytes": path.stat().st_size,
            "at": time.strftime("%Y-%m-%d %H:%M", time.localtime(path.stat().st_mtime))}


def _sample_keywords(limit: int = 24) -> list[dict]:
    from webapp.http_adapters import _call
    return _call(vault.cloud.base, f"/api/keywords?limit={limit}").get("items", [])


# ---------------------------------------------------------------- 启动
def bootstrap() -> None:
    wait_cloud()
    from webapp.http_adapters import _call
    _call(vault.cloud.base, "/api/owner", {"address": vault.owner_address})

    if cdb.scalar("SELECT COUNT(*) FROM documents_plain", default=0) == 0:
        print("[client] 首次启动，导入 data/corpus 语料并建立索引…", flush=True)
        o = vault.owner()
        o.finalized = False                  # 首次建索引：允许逐篇 ingest
        for path in sorted(CORPUS_DIR.glob("*.txt")):
            text = path.read_text(encoding="utf-8")
            o.ingest_text(path.name, text)
            cdb.execute("INSERT INTO documents_plain(doc_id,filename,text,updated_at) "
                        "VALUES(?,?,?,?)",
                        (doc_pseudonym(vault.master.k_docid, path.name), path.name,
                         text, time.time()))
        info = o.finalize(model_path=vault.model_path,
                          user_keys_path=KEYS / "user_keys.json",
                          manifest_path=KEYS / "owner_manifest.json")
        vault._owner = o
        vault.persist(info)
        cdb.audit("seed_corpus", actor="owner", detail=f"{info['doc_count']} 篇")

    if not vault.users():
        user = vault.create_user("user-01")
        o = vault.owner()
        o.grant(user["address"], user["kem_pub"])
        vault.put_key("keyring", o.keyring.to_dict())
        cdb.execute("INSERT INTO grants(owner,user,doc_ids,granted_at) VALUES(?,?,?,?)",
                    (vault.owner_address, user["address"], None, time.time()))
        print(f"[client] 已创建默认使用者 {user['address'][:12]}… 并授权全部文档", flush=True)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    if len(sys.argv) > 1 and sys.argv[1] not in ("start",):
        CLOUD_BASE = sys.argv[1]
        vault.cloud.base = CLOUD_BASE.rstrip("/")
        vault.chain.base = CLOUD_BASE.rstrip("/")
    bootstrap()
    serve(router, port=int(sys.argv[2]) if len(sys.argv) > 2 else 5101,
          name="client", static_dir=STATIC)
