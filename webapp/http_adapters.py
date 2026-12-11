"""客户端侧适配器：把「云」和「链」变成 HTTP 客户端。

这层是信任边界的实现手段。DataOwner / DataUser 原本直接操作同进程的
CloudServer，现在它们面对的是 HttpCloud——所有调用都跨进程序列化到云端服务，
因此**客户端进程持有密钥，云端进程只拿到密文、tag、陷门与交易**。

接口与原对象保持一致（鸭子类型），所以 se/ 下的协议代码一行未改。
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Dict, List

DEFAULT_CLOUD = "http://127.0.0.1:5100"


def _call(base: str, path: str, payload: dict | None = None,
          method: str | None = None, timeout: float = 30.0):
    url = base.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=method or ("POST" if data is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8"))
        except Exception:                                  # noqa: BLE001
            body = {"error": str(exc)}
        kind = body.get("kind")
        message = body.get("error") or str(exc)
        if exc.code == 403 or kind == "permission":
            raise PermissionError(message) from None
        if exc.code == 404 or kind == "not_found":
            raise FileNotFoundError(message) from None
        raise RuntimeError(message) from None
    except urllib.error.URLError as exc:
        raise ConnectionError(f"云端服务不可达（{base}）：{exc.reason}") from None


class HttpCloud:
    """云端服务的客户端替身。只持有 base URL，不持有任何密钥。"""

    def __init__(self, base: str = DEFAULT_CLOUD, name: str = "cloud-01"):
        self.base = base.rstrip("/")
        self.name = name
        self.chain = None                 # 由 HttpChainClient 单独注入
        self.index_sizes = {"raw": 0, "stored": 0}
        self.stats = {"queries": 0, "docs_returned": 0, "denied": 0, "index_bytes": 0}

    # ---------------- 索引 ----------------
    def put_index(self, payload: dict, compress: bool | None = None) -> None:
        out = _call(self.base, "/api/index", {"payload": payload})
        self.index_sizes = out.get("sizes") or self.index_sizes

    def get_index(self) -> dict:
        return _call(self.base, "/api/index")

    def load_index(self):
        from se.index.inverted_index import EncryptedInvertedIndex
        return EncryptedInvertedIndex.from_payload(self.get_index())

    def index_meta(self) -> dict:
        return _call(self.base, "/api/index/meta")

    def restore_index(self) -> None:
        _call(self.base, "/api/index/restore", {})

    # ---------------- 文档 ----------------
    def put_document(self, doc_id: str, blob: bytes, size: int | None = None,
                     kem: bool = False) -> None:
        _call(self.base, "/api/doc", {
            "doc_id": doc_id, "blob": base64.b64encode(blob).decode(),
            "size": size if size is not None else len(blob), "kem": kem})

    def get_document(self, doc_id: str) -> bytes:
        out = _call(self.base, f"/api/doc/{doc_id}")
        return base64.b64decode(out["blob"])

    def delete_document(self, doc_id: str) -> bool:
        return bool(_call(self.base, f"/api/doc/{doc_id}", method="DELETE").get("ok"))

    def manifest(self) -> Dict[str, dict]:
        return _call(self.base, "/api/manifest")

    def is_kem_document(self, doc_id: str) -> bool:
        return bool(self.manifest().get(doc_id, {}).get("kem", False))

    def download(self, doc_ids: List[str]) -> Dict[str, str]:
        return {d: base64.b64encode(self.get_document(d)).decode() for d in doc_ids}

    # ---------------- 胶囊 ----------------
    def put_keyring(self, bundle: dict) -> None:
        _call(self.base, "/api/keyring", {"bundle": bundle})

    def get_keyring(self) -> dict:
        return _call(self.base, "/api/keyring")

    def get_capsule(self, doc_id: str, user: str) -> dict | None:
        out = _call(self.base, f"/api/capsule/{doc_id}/{user}")
        return out.get("capsule")

    def drop_capsule(self, doc_id: str, user: str) -> bool:
        bundle = self.get_keyring()
        entries = bundle.get("capsules", {}).get(doc_id)
        if not entries or user not in entries:
            return False
        entries.pop(user)
        if not entries:
            bundle["capsules"].pop(doc_id, None)
        self.put_keyring(bundle)
        return True

    def revoke_user(self, user: str) -> int:
        bundle = self.get_keyring()
        removed = 0
        for doc_id in list(bundle.get("capsules", {})):
            if bundle["capsules"][doc_id].pop(user, None) is not None:
                removed += 1
            if not bundle["capsules"][doc_id]:
                bundle["capsules"].pop(doc_id)
        self.put_keyring(bundle)
        return removed

    def keyring_stats(self) -> dict:
        bundle = self.get_keyring()
        per_user: Dict[str, int] = {}
        for entries in bundle.get("capsules", {}).values():
            for user in entries:
                per_user[user] = per_user.get(user, 0) + 1
        return {"documents": len(bundle.get("capsules", {})),
                "capsules": sum(len(e) for e in bundle.get("capsules", {}).values()),
                "per_user": per_user}

    # ---------------- 检索 ----------------
    def search(self, trapdoor: dict, verify_mode: str = "full") -> dict:
        return _call(self.base, "/api/search",
                     {"trapdoor": trapdoor, "verify_mode": verify_mode})

    # ---------------- 演示 ----------------
    def tamper_drop_posting(self, doc_id: str) -> int:
        return int(_call(self.base, "/api/tamper/drop", {"doc_id": doc_id})["touched"])

    def summary(self) -> dict:
        return _call(self.base, "/api/summary")


class HttpChainClient:
    """模拟链的客户端替身，接口对齐 SimChain 的公开方法。

    这样 se.chain.sim_chain.ChainClient 可以原样叠在上面：
        ChainClient(HttpChainClient(base), key) → 签名照旧，只是提交走 HTTP。
    """

    def __init__(self, base: str = DEFAULT_CLOUD):
        self.base = base.rstrip("/")

    @property
    def height(self) -> int:
        return int(_call(self.base, "/api/summary").get("chain_height", 0))

    def account(self, address: str) -> dict:
        return _call(self.base, f"/api/chain/account?address={address}")

    def submit(self, tx: dict) -> dict:
        return _call(self.base, "/api/chain/tx", {"tx": tx})

    def call(self, method: str, args: dict | None = None, sender: str | None = None):
        return _call(self.base, "/api/chain/call",
                     {"method": method, "args": args or {}, "sender": sender})["result"]

    def verify_chain(self) -> dict:
        return _call(self.base, "/api/chain/ledger").get("verify", {})

    def ledger(self) -> dict:
        return _call(self.base, "/api/chain/ledger")
