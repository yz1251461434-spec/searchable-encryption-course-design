"""极简区块链模拟器（纯 Python，零依赖）。

定位：课程设计里"用区块链做可信第三方验证"的教学实现。它不是生产链，
但把可信执行的关键要素都落实了：

1. **交易不可伪造**：每笔交易由发送方 secp256k1 私钥签名，交易哈希覆盖
   全部字段，节点用公钥验签并校验 from 与公钥地址一致；
2. **防重放**：账户 nonce 单调递增，必须等于当前 nonce；
3. **不可篡改**：区块头含前块哈希与状态根，出块需满足 PoW 难度前缀，
   改任一历史区块都会导致后续哈希链断裂；
4. **状态一致性**：区块状态根 = SHA256(规范化合约状态)；
5. **事件与回执**：合约执行产生事件日志，落盘可审计。

与以太坊的差异在 docs/分工与模块设计.md 中说明（哈希函数、费用模型、
最终性等）。
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..canon import dumps, digest, digest_bytes
from ..crypto.ecdsa import KeyPair, address_of, verify
from .contract import SearchIndexVerifier

GENESIS_HASH = hashlib.sha256(b"ai-se-blockchain/genesis").hexdigest()


class SimChain:
    def __init__(self, path: str | Path | None = None, difficulty: int = 2,
                 autosave: bool = True):
        self.path = Path(path) if path else None
        self.difficulty = max(1, difficulty)
        self.autosave = autosave
        self.blocks: List[dict] = []
        self.accounts: Dict[str, dict] = {}
        self.txs: Dict[str, dict] = {}
        self.state: dict = {}
        self.contract = SearchIndexVerifier()
        if self.path and self.path.exists():
            self._load()
        else:
            self._genesis()

    # ------------------------------------------------------------ 初始化
    def _genesis(self) -> None:
        self.state = self.contract.initial_state()
        genesis = {
            "height": 0,
            "prev_hash": "0" * 64,
            "timestamp": 0,
            "tx_ids": [],
            "state_root": digest(self.state),
            "nonce": 0,
        }
        genesis["hash"] = digest(genesis)
        self.blocks = [genesis]

    # ------------------------------------------------------------ 持久化
    def _save(self) -> None:
        if not (self.path and self.autosave):
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "difficulty": self.difficulty,
            "blocks": self.blocks,
            "accounts": self.accounts,
            "txs": self.txs,
            "state": self.state,
        }
        self.path.write_text(dumps(payload), encoding="utf-8")

    def _load(self) -> None:
        data = __import__("json").loads(self.path.read_text(encoding="utf-8"))
        self.difficulty = int(data.get("difficulty", self.difficulty))
        self.blocks = data["blocks"]
        self.accounts = data["accounts"]
        self.txs = data["txs"]
        self.state = data["state"]

    # ------------------------------------------------------------ 查询
    @property
    def height(self) -> int:
        return self.blocks[-1]["height"]

    @property
    def head(self) -> dict:
        return self.blocks[-1]

    def account(self, address: str) -> dict:
        return self.accounts.setdefault(address, {"nonce": 0, "created": time.time()})

    def balance_of(self, address: str) -> dict:
        return {"address": address, "nonce": self.account(address)["nonce"]}

    def call(self, method: str, args: dict | None = None,
             sender: Optional[str] = None) -> Any:
        """只读调用（不产生交易）。"""
        return self.contract.view(self.state, method, args or {}, sender)

    def verify_chain(self) -> dict:
        """校验哈希链与状态根，用于演示"改账本会被发现"。"""
        prev = "0" * 64
        for blk in self.blocks:
            header = {k: v for k, v in blk.items() if k != "hash"}
            if digest(header) != blk["hash"]:
                return {"ok": False, "height": blk["height"], "reason": "区块哈希不匹配"}
            if blk["prev_hash"] != prev:
                return {"ok": False, "height": blk["height"], "reason": "前块哈希断裂"}
            prev = blk["hash"]
        if digest(self.state) != self.blocks[-1]["state_root"]:
            return {"ok": False, "height": self.height, "reason": "状态根不匹配"}
        return {"ok": True, "height": self.height, "reason": "链完整"}

    # ------------------------------------------------------------ 提交交易
    @staticmethod
    def tx_hash(tx: dict) -> str:
        body = {k: v for k, v in tx.items() if k != "sig"}
        return digest(body)

    def submit(self, tx: dict) -> dict:
        """校验 → 执行 → 打包出块 → 返回回执。失败交易也会出块（留证）。"""
        tx_id = self.tx_hash(tx)
        sender = tx.get("from", "")
        receipt = {"tx_id": tx_id, "block_height": None, "success": False,
                   "error": "", "events": [], "return": None}

        # 1) 签名与身份
        if tx.get("method") is None:
            receipt["error"] = "缺少 method"
            return self._mine(receipt, tx_id, tx)
        pub = tx.get("pub", "")
        if not pub or address_of(pub) != sender:
            receipt["error"] = "发送方地址与公钥不匹配"
            return self._mine(receipt, tx_id, tx)
        if not verify(pub, digest_bytes({k: v for k, v in tx.items() if k != "sig"}),
                      bytes.fromhex(tx.get("sig", ""))):
            receipt["error"] = "签名校验失败"
            return self._mine(receipt, tx_id, tx)

        # 2) nonce 防重放
        acct = self.account(sender)
        if int(tx.get("nonce", -1)) != acct["nonce"]:
            receipt["error"] = f"nonce 不匹配（期望 {acct['nonce']}）"
            return self._mine(receipt, tx_id, tx)

        # 3) 执行合约
        try:
            self.state["_pending_height"] = self.height + 1
            result = self.contract.apply(self.state, tx["method"], tx.get("args", {}), sender)
            receipt["success"] = True
            receipt["return"] = result.get("return")
            receipt["events"] = result.get("events", [])
            acct["nonce"] += 1
        except Exception as exc:                      # 合约抛错：交易上链但标记失败
            receipt["error"] = str(exc) or exc.__class__.__name__
            acct["nonce"] += 1

        return self._mine(receipt, tx_id, tx)

    # ------------------------------------------------------------ 出块
    def _mine(self, receipt: dict, tx_id: str, tx: dict) -> dict:
        self.txs[tx_id] = {k: v for k, v in tx.items() if k != "sig"} | {
            "tx_id": tx_id, "status": "success" if receipt["success"] else "failed",
            "error": receipt["error"],
        }
        header = {
            "height": self.height + 1,
            "prev_hash": self.head["hash"],
            "timestamp": round(time.time(), 3),
            "tx_ids": [tx_id],
            "state_root": digest(self.state),
        }
        nonce = 0
        while True:
            candidate = header | {"nonce": nonce}
            h = digest(candidate)
            if h.startswith("0" * self.difficulty):
                candidate["hash"] = h
                self.blocks.append(candidate)
                break
            nonce += 1
        receipt["block_height"] = self.height
        receipt["block_hash"] = self.blocks[-1]["hash"]
        self._save()
        return receipt


class ChainClient:
    """角色侧客户端：签名、发交易、读状态。"""

    def __init__(self, chain: SimChain, key: KeyPair):
        self.chain = chain
        self.key = key
        self.address = key.address
        self.chain.account(self.address)

    # ---------------- 底层 ----------------
    def submit(self, method: str, args: dict | None = None) -> dict:
        tx = {
            "from": self.address,
            "pub": self.key.pub_hex,
            "nonce": self.chain.account(self.address)["nonce"],
            "method": method,
            "args": args or {},
            "ts": round(time.time(), 3),
        }
        tx["sig"] = self.key.sign(digest_bytes(tx)).hex()
        return self.chain.submit(tx)

    def call(self, method: str, args: dict | None = None) -> Any:
        return self.chain.call(method, args, self.address)

    # ---------------- 合约方法 ----------------
    def commit_index(self, owner: str, root: str, version: int,
                     doc_count: int, keyword_count: int, epoch: int = 0) -> dict:
        return self.submit("commitIndex", {
            "owner": owner, "root": root, "version": version,
            "doc_count": doc_count, "keyword_count": keyword_count,
            "epoch": int(epoch),
        })

    def grant_access(self, owner: str, user: str) -> dict:
        return self.submit("grantAccess", {"owner": owner, "user": user})

    def revoke_access(self, owner: str, user: str) -> dict:
        return self.submit("revokeAccess", {"owner": owner, "user": user})

    def verify_result(self, payload: dict) -> dict:
        return self.submit("verifyResult", payload)

    def submit_proof(self, owner: str, proof: dict) -> dict:
        """O(1) 路径：把链下算好的结果承诺与打开证明提交上链。"""
        return self.submit("submitProof", {"owner": owner, "proof": proof})

    def challenge_result(self, request_id: str, entries: list, hits: list,
                         mode: str = "AND", groups=None) -> dict:
        """欺诈证明：争议时才上链重算。"""
        args = {"request_id": request_id, "entries": entries, "hits": hits, "mode": mode}
        if groups is not None:
            args["groups"] = groups
        return self.submit("challengeResult", args)

    def proof_record(self, request_id: str) -> dict | None:
        return self.call("getProof", {"request_id": request_id})

    def has_access(self, owner: str, user: str) -> bool:
        return bool(self.call("hasAccess", {"owner": owner, "user": user}))

    def index_commit(self, owner: str) -> dict | None:
        return self.call("getIndexCommit", {"owner": owner})

    def request_record(self, request_id: str) -> dict | None:
        return self.call("getRequest", {"request_id": request_id})
