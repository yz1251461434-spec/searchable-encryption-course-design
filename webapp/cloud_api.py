"""云端服务（端口 5100）：**只碰密文**。

这个进程里没有任何私钥、没有任何明文文档、也不知道查询词。
它能做的只有：存密文、拿陷门匹配、返回可验证的应答包、记审计。
所以"可搜索加密"在这里是真的——把它的库文件单独拷给别人也解不开。

    python -X utf8 -m webapp.cloud_api
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from webapp.db import open_cloud                                # noqa: E402
from webapp.db_store import DBChain, DBCloud                    # noqa: E402
from webapp.httpkit import Router, serve                        # noqa: E402

DB_FILE = Path(sys.argv[1]) if len(sys.argv) > 1 else None
db = open_cloud(DB_FILE)
chain = DBChain(db, difficulty=1)
cloud = DBCloud(db, chain=chain, owner_address=db.meta_get("owner_address"))
router = Router()


# ---------------------------------------------------------------- 基础
@router.get("/api/db/tables")
def db_tables(req):
    """云端自报数据库结构与行数。

    界面上的「数据库」页用它展示真实存储 —— 有意思的是，即使把这张表
    原样贴出来，看到的也只有 tag、假名和 base64 密文，没有一个明文词。
    """
    tables = []
    for row in db.query("SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        name = row["name"]
        tables.append({
            "name": name,
            "rows": db.scalar(f'SELECT COUNT(*) FROM "{name}"', default=0),
            "columns": [c["name"] for c in db.query(f'PRAGMA table_info("{name}")')],
        })
    path = db.path
    wal = Path(str(path) + "-wal")
    return {
        "role": "cloud",
        "path": str(path),
        "bytes": path.stat().st_size if path.exists() else 0,
        "wal_bytes": wal.stat().st_size if wal.exists() else 0,
        "tables": tables,
    }


@router.get("/api/health")
def health(req):
    return {"ok": True, "role": "cloud", "name": cloud.name,
            "owns_plaintext": False, "owns_private_keys": False,
            "db": str(db.path)}


@router.get("/api/summary")
def summary(req):
    data = cloud.summary()
    data["chain_height"] = chain.height
    data["owner_address"] = cloud.owner_address
    data["denied"] = cloud.stats["denied"]
    return data


@router.post("/api/owner")
def set_owner(req):
    addr = req.json.get("address", "")
    if not addr:
        raise ValueError("缺少 address")
    cloud.owner_address = addr
    db.meta_set("owner_address", addr)
    db.audit("set_owner", actor="client", target=addr)
    return {"ok": True, "owner_address": addr}


# ---------------------------------------------------------------- 索引
@router.get("/api/index")
def get_index(req):
    return cloud.get_index()


@router.post("/api/index")
def put_index(req):
    payload = req.json.get("payload") or req.json
    if not isinstance(payload, dict) or "entries" not in payload:
        raise ValueError("payload 必须是含有 entries 的索引结构")
    cloud.put_index(payload)
    db.audit("put_index", actor="owner", target=str(payload.get("root"))[:16],
             detail=f"epoch={payload.get('epoch')} version={payload.get('version')}")
    return {"ok": True, "root": payload.get("root"),
            "sizes": cloud.index_sizes}


@router.post("/api/index/restore")
def restore_index(req):
    cloud.restore_index()
    db.audit("restore_index", actor="admin")
    return {"ok": True}


@router.get("/api/index/meta")
def index_meta(req):
    return db.meta_get("index_meta", {}) or {}


# ---------------------------------------------------------------- 文档（密文）
@router.post("/api/doc")
def put_doc(req):
    body = req.json
    doc_id = body.get("doc_id")
    if not doc_id:
        raise ValueError("缺少 doc_id")
    blob = base64.b64decode(body["blob"])
    cloud.put_document(doc_id, blob, size=body.get("size"), kem=bool(body.get("kem", True)))
    db.audit("put_document", actor="owner", target=doc_id,
             detail=f"{len(blob)} B, kem={bool(body.get('kem', True))}")
    return {"ok": True, "doc_id": doc_id, "size": len(blob)}


@router.get(r"/api/doc/(?P<doc_id>[0-9a-f]+)")
def get_doc(req, doc_id: str):
    blob = cloud.get_document(doc_id)
    return {"doc_id": doc_id, "blob": base64.b64encode(blob).decode(),
            "size": len(blob), "kem": cloud.is_kem_document(doc_id)}


@router.delete(r"/api/doc/(?P<doc_id>[0-9a-f]+)")
def del_doc(req, doc_id: str):
    ok = cloud.delete_document(doc_id)
    db.audit("delete_document", actor="owner", target=doc_id, ok=ok)
    return {"ok": ok}


@router.get("/api/manifest")
def manifest(req):
    return cloud.manifest()


# ---------------------------------------------------------------- 检索
@router.post("/api/search")
def search(req):
    body = req.json
    trapdoor = body.get("trapdoor")
    if not isinstance(trapdoor, dict) or not trapdoor.get("tags"):
        raise ValueError("缺少陷门（tags 为空）")
    try:
        bundle = cloud.search(trapdoor, body.get("verify_mode", "full"))
    except PermissionError as exc:
        db.audit("search_denied", actor=trapdoor.get("user", ""), ok=False,
                 detail=str(exc))
        raise
    db.audit("search", actor=trapdoor.get("user", ""),
             target=trapdoor.get("request_id", ""),
             detail=f"命中 {len(bundle['hits'])} 篇, tags={len(trapdoor.get('tags', []))}")
    return bundle


# ---------------------------------------------------------------- 胶囊
@router.get("/api/keyring")
def get_keyring(req):
    return cloud.get_keyring()


@router.post("/api/keyring")
def put_keyring(req):
    bundle = req.json.get("bundle") or req.json
    cloud.put_keyring(bundle)
    stats = cloud.keyring_stats()
    db.audit("put_keyring", actor="owner",
             detail=f"capsules={stats['capsules']} docs={stats['documents']}")
    return {"ok": True, "stats": stats}


@router.get(r"/api/capsule/(?P<doc_id>[0-9a-f]+)/(?P<user>[0-9a-zA-Zx]+)")
def capsule(req, doc_id: str, user: str):
    cap = cloud.get_capsule(doc_id, user)
    return {"doc_id": doc_id, "user": user, "capsule": cap}


# ---------------------------------------------------------------- 明细视图
@router.get(r"/api/entry/(?P<tag>[0-9a-f]+)")
def entry(req, tag: str):
    detail = cloud.entry_detail(tag)
    if detail is None:
        raise KeyError(f"索引中没有 tag {tag}")
    return detail


@router.get("/api/keywords")
def keywords(req):
    return {"items": cloud.keyword_sample(req.qi("limit", 30))}


# ---------------------------------------------------------------- 链
@router.post("/api/chain/tx")
def submit_tx(req):
    tx = req.json.get("tx")
    if not isinstance(tx, dict):
        raise ValueError("缺少交易体")
    receipt = chain.submit(tx)
    db.audit("tx", actor=tx.get("from", ""), target=tx.get("method", ""),
             ok=bool(receipt.get("success")) and receipt.get("return") is not False,
             detail=receipt.get("error") or f"block={receipt.get('block_height')}")
    return receipt


@router.post("/api/chain/call")
def chain_call(req):
    body = req.json
    return {"result": chain.call(body.get("method", ""), body.get("args") or {},
                                 body.get("sender"))}


@router.get("/api/chain/account")
def chain_account(req):
    addr = req.q("address", "")
    return chain.account(addr)


@router.get("/api/chain/ledger")
def ledger(req):
    data = chain.ledger()
    data["consensus"] = {"difficulty": chain.difficulty, "pow": "SHA-256 前缀零"}
    return data


# ---------------------------------------------------------------- 审计与演示
@router.get("/api/audit")
def audit(req):
    return {"items": db.audit_rows(req.qi("limit", 80))}


@router.post("/api/tamper/drop")
def tamper_drop(req):
    doc_id = req.json.get("doc_id")
    if not doc_id:
        raise ValueError("缺少 doc_id")
    return {"ok": True, "touched": cloud.tamper_drop_posting(doc_id)}


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    serve(router, port=int(sys.argv[2]) if len(sys.argv) > 2 else 5100, name="cloud")
