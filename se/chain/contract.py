"""SearchIndexVerifier 合约逻辑（Python 版，供模拟链执行）。

对应 Solidity 源码 contracts/SearchIndexVerifier.sol。合约负责两件事：

A. **索引承诺上链**：数据拥有者提交索引 Merkle 根 + 版本号 + 规模统计，
   任何人可查；根一旦写入，云服务器无法用旧索引或伪造索引应答。
B. **结果验证**：对一次检索应答，合约逐条校验 Merkle 路径、倒排列表摘要，
   并从倒排列表重算命中集合，与云服务器声称的结果比对；同时要求提交方
   （数据使用者）给出它对同一份应答包的独立摘要，确保"链上验的"就是
   "客户端看到的"。

设计取舍：真实以太坊上重算并校验整份倒排列表的 gas 成本很高，生产系统
会把完整性校验做成乐观挑战（challenge-response）或 zk 证明；课程演示中
直接重算，逻辑等价、便于展示。差异在报告"系统局限"一节讨论。
"""

from __future__ import annotations

from typing import Any, Dict

from ..canon import digest
from ..protocol import bundle_digest, recompute_hits, verify_entries
from .zk import verify_result_proof


class SearchIndexVerifier:
    name = "SearchIndexVerifier"

    # ------------------------------------------------------------ 状态
    def initial_state(self) -> dict:
        return {
            "name": self.name,
            "indexes": {},          # owner -> 索引承诺
            "access": {},           # owner -> {user: True}
            "requests": {},         # request_id -> 验证记录
            "proofs": {},           # request_id -> 承诺证明记录（O(1) 路径）
            "challenge_window": 20, # 挑战窗口（区块数）
            "stats": {"commits": 0, "verifications": 0, "verified": 0, "rejected": 0,
                      "proofs": 0, "proofs_ok": 0, "challenges": 0, "frauds": 0},
            "_pending_height": 0,
        }

    # ------------------------------------------------------------ 只读接口
    def view(self, state: dict, method: str, args: dict, sender: str | None) -> Any:
        if method == "hasAccess":
            owner, user = args["owner"], args["user"]
            if user == owner:
                return True
            return bool(state["access"].get(owner, {}).get(user, False))
        if method == "getIndexCommit":
            return state["indexes"].get(args["owner"])
        if method == "getRequest":
            return state["requests"].get(args["request_id"])
        if method == "stats":
            return state["stats"]
        if method == "getProof":
            return state["proofs"].get(args["request_id"])
        if method == "listOwners":
            return sorted(state["indexes"])
        raise ValueError(f"未知的只读方法：{method}")

    # ------------------------------------------------------------ 写接口
    def apply(self, state: dict, method: str, args: dict, sender: str) -> dict:
        handler = getattr(self, "_" + method, None)
        if handler is None:
            raise ValueError(f"未知的合约方法：{method}")
        return handler(state, args, sender)

    # ---------------- 索引承诺 ----------------
    def _commitIndex(self, state: dict, args: dict, sender: str) -> dict:
        owner = args.get("owner", sender)
        if owner != sender:
            raise ValueError("只有索引拥有者本人可以提交承诺")
        root = args["root"]
        version = int(args["version"])
        if len(root) != 64:
            raise ValueError("root 必须是 32 字节十六进制")
        prev = state["indexes"].get(owner)
        if prev and version <= int(prev["version"]):
            raise ValueError(f"版本号必须递增（当前 {prev['version']}）")
        state["indexes"][owner] = {
            "root": root,
            "version": version,
            "doc_count": int(args.get("doc_count", 0)),
            "keyword_count": int(args.get("keyword_count", 0)),
            "epoch": int(args.get("epoch", 0)),
            "block": state["_pending_height"],
            "committer": sender,
        }
        state["stats"]["commits"] += 1
        return {"return": root,
                "events": [{"event": "IndexCommitted", "owner": owner, "root": root,
                            "version": version,
                            "doc_count": int(args.get("doc_count", 0)),
                            "keyword_count": int(args.get("keyword_count", 0)),
                            "epoch": int(args.get("epoch", 0))}]}

    # ---------------- 授权 ----------------
    def _grantAccess(self, state: dict, args: dict, sender: str) -> dict:
        owner = args.get("owner", sender)
        if owner != sender:
            raise ValueError("只有索引拥有者可以授权")
        user = args["user"]
        state["access"].setdefault(owner, {})[user] = True
        return {"return": True,
                "events": [{"event": "AccessGranted", "owner": owner, "user": user}]}

    def _revokeAccess(self, state: dict, args: dict, sender: str) -> dict:
        owner = args.get("owner", sender)
        if owner != sender:
            raise ValueError("只有索引拥有者可以撤销授权")
        state["access"].setdefault(owner, {}).pop(args["user"], None)
        return {"return": True,
                "events": [{"event": "AccessRevoked", "owner": owner, "user": args["user"]}]}

    # ---------------- 结果验证 ----------------
    def _verifyResult(self, state: dict, args: dict, sender: str) -> dict:
        owner = args["owner"]
        request_id = str(args["request_id"])
        root = args["root"]
        mode = str(args.get("mode", "AND")).upper()
        entries = args.get("entries", [])
        hits = sorted(args.get("hits", []))
        groups = args.get("groups") or [[e["tag"] for e in entries if e.get("present")]]

        commit = state["indexes"].get(owner)
        if not commit:
            raise ValueError("该拥有者尚未提交索引承诺")
        if request_id in state["requests"]:
            raise ValueError("request_id 重复（防重放）")

        reasons: list[str] = []
        completeness_checked = False

        if root != commit["root"]:
            reasons.append("应答根与链上承诺不一致：可能使用了过期或伪造的索引")
        else:
            ok, entry_reasons = verify_entries(root, entries)
            reasons.extend(entry_reasons)
            expected = recompute_hits(entries, mode, groups)
            if expected is None:
                reasons.append("应答未附倒排列表或条目缺失，无法在链上重算完整性")
            else:
                completeness_checked = True
                if expected != hits:
                    only_claimed = sorted(set(hits) - set(expected))
                    missing = sorted(set(expected) - set(hits))
                    reasons.append(f"结果与倒排列表不一致：多返回 {only_claimed}，漏返回 {missing}")

            expect_digest = bundle_digest(request_id, root, entries, hits, groups)
            if str(args.get("verifier_digest", "")) != expect_digest:
                reasons.append("验证摘要不匹配：客户端验证的应答包与提交上链的不一致")

        ok = not reasons
        state["requests"][request_id] = {
            "owner": owner,
            "verifier": sender,
            "root": root,
            "mode": mode,
            "entry_count": len(entries),
            "result_count": len(hits),
            "result_digest": digest(hits),
            "ok": ok,
            "reasons": reasons,
            "completeness_checked": completeness_checked,
            "block": state["_pending_height"],
        }
        state["stats"]["verifications"] += 1
        state["stats"]["verified" if ok else "rejected"] += 1

        event = "SearchVerified" if ok else "SearchRejected"
        return {"return": ok,
                "events": [{"event": event, "request_id": request_id, "owner": owner,
                            "root": root, "result_count": len(hits),
                            "result_digest": digest(hits), "reasons": reasons,
                            "completeness_checked": completeness_checked}]}

    # ---------------- 常数验证：承诺 + 打开证明（O(1)） ----------------
    def _submitProof(self, state: dict, args: dict, sender: str) -> dict:
        """链下算出结果承诺与打开证明，链上只做 O(1) 验证。

        与 _verifyResult（重算整份倒排列表）形成两条路径：
        - proof 路径：验证与结果规模无关，适合大索引；
        - full 路径：逻辑最直接，适合审计/争议场景。
        """
        owner = args["owner"]
        payload = dict(args.get("proof", {}))
        request_id = str(payload.get("request_id", ""))
        commit = state["indexes"].get(owner)
        if not commit:
            raise ValueError("该拥有者尚未提交索引承诺")
        if not request_id:
            raise ValueError("缺少 request_id")
        if request_id in state["proofs"]:
            raise ValueError("request_id 重复（防重放）")

        reasons = []
        if payload.get("root") != commit["root"]:
            reasons.append("承诺绑定的索引根与链上承诺不一致")
        if not verify_result_proof(payload):
            reasons.append("承诺打开证明无效：提交方无法证明其知道承诺中的值")

        ok = not reasons
        state["proofs"][request_id] = {
            "owner": owner,
            "submitter": sender,
            "root": payload.get("root"),
            "commitment": payload.get("commitment"),
            "value_digest": payload.get("value_digest"),
            "result_count": int(payload.get("result_count", 0)),
            "ok": ok,
            "reasons": reasons,
            "block": state["_pending_height"],
            "challenged": False,
            "fraud": False,
        }
        state["stats"]["proofs"] += 1
        if ok:
            state["stats"]["proofs_ok"] += 1
        return {"return": ok,
                "events": [{"event": "ResultProofAccepted" if ok else "ResultProofRejected",
                            "request_id": request_id, "owner": owner,
                            "result_count": int(payload.get("result_count", 0)),
                            "reasons": reasons}]}

    def _challengeResult(self, state: dict, args: dict, sender: str) -> dict:
        """欺诈证明：挑战窗口内提交倒排列表，合约重算一次 O(n)。

        只在争议时付出 O(n) 成本——这是"乐观验证"把常态成本压到 O(1) 的关键。
        """
        request_id = str(args["request_id"])
        record = state["proofs"].get(request_id)
        if not record:
            raise ValueError("没有可挑战的证明记录")
        if record["challenged"]:
            raise ValueError("该请求已被挑战过")
        window = int(state.get("challenge_window", 20))
        if state["_pending_height"] - int(record["block"]) > window:
            raise ValueError(f"挑战窗口已关闭（>{window} 个区块）")

        entries = args.get("entries", [])
        hits = sorted(args.get("hits", []))
        mode = str(args.get("mode", "AND")).upper()
        groups = args.get("groups")

        ok_entries, entry_reasons = verify_entries(record["root"], entries)
        expected = recompute_hits(entries, mode, groups)
        fraud = False
        reasons = list(entry_reasons)
        if not ok_entries:
            fraud = True
        elif expected is None:
            reasons.append("挑战方未提供足以重算的倒排列表")
        elif expected != hits:
            fraud = True
            reasons.append(f"重算结果与承诺不一致：应 {len(expected)} 篇，承诺 {len(hits)} 篇")
        elif digest(hits) != record.get("value_digest"):
            fraud = True
            reasons.append("重算摘要与承诺摘要不一致")

        record["challenged"] = True
        record["fraud"] = fraud
        record["challenge_reasons"] = reasons
        state["stats"]["challenges"] += 1
        if fraud:
            state["stats"]["frauds"] += 1
        return {"return": fraud,
                "events": [{"event": "FraudProven" if fraud else "ChallengeDismissed",
                            "request_id": request_id, "challenger": sender,
                            "reasons": reasons}]}
