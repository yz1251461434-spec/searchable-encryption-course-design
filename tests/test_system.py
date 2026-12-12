"""端到端系统测试：三实体交互 + 授权 + 篡改检测 + 链上审计。"""

import shutil
import tempfile
import unittest
from pathlib import Path

from se.chain.sim_chain import SimChain
from se.cloud import CloudServer
from se.config import Settings
from tests.helpers import SAMPLE_DOCS, System


class SystemTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="se-test-"))
        self.sys = System(self.tmp, Settings(), SAMPLE_DOCS)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestHappyPath(SystemTestBase):
    def test_index_committed_on_chain(self):
        commit = self.sys.chain.call("getIndexCommit", {"owner": self.sys.owner.address})
        self.assertEqual(commit["root"], self.sys.info["root"])
        self.assertEqual(commit["doc_count"], len(SAMPLE_DOCS))
        self.assertEqual(commit["version"], 1)

    def test_search_verify_decrypt(self):
        result = self.sys.user.search("糖尿病", limit=10)
        self.assertTrue(result["verification"]["ok"], result["verification"]["reasons"])
        self.assertEqual(result["verification"]["completeness"], "passed")
        names = {d["filename"] for d in result["documents"]}
        self.assertIn("a_糖尿病门诊.txt", names)
        self.assertIn("b_糖尿病肾病.txt", names)
        self.assertNotIn("c_信用卡逾期.txt", names)
        for doc in result["documents"]:
            self.assertIn("糖尿病", doc["text"])

    def test_contract_confirmation_required_before_decryption(self):
        from unittest.mock import patch
        user = self.sys.user
        for mode, method in (("full", "verify_result"), ("proof", "submit_proof")):
            for receipt in (None, {}, {"success": True}, {"success": True, "return": False},
                            {"success": False, "return": True}, {"success": True, "return": 1}):
                with self.subTest(mode=mode, receipt=receipt), patch.object(
                    user.client, method, return_value=receipt
                ) as submit, patch.object(user, "decrypt") as decrypt:
                    result = user.search("糖尿病", onchain_mode=mode)
                    submit.assert_called_once()
                    decrypt.assert_not_called()
                    self.assertFalse(result["verification"]["ok"])
                    self.assertTrue(result["verification"]["reasons"])
                    self.assertEqual(result["documents"], [])

    def test_multikeyword_and(self):
        result = self.sys.user.search("糖尿病 视网膜病变", limit=10)
        self.assertTrue(result["verification"]["ok"])
        self.assertIn("a_糖尿病门诊.txt", {d["filename"] for d in result["documents"]})

    def test_unrelated_keyword_empty(self):
        result = self.sys.user.search("量子纠缠", limit=10)
        self.assertTrue(result["verification"]["ok"])
        self.assertEqual(result["bundle"]["hits"], [])

    def test_chain_audit_record(self):
        result = self.sys.user.search("逾期", limit=10)
        rid = result["trapdoor"]["request_id"]
        record = self.sys.chain.call("getRequest", {"request_id": rid})
        self.assertTrue(record["ok"])
        self.assertTrue(record["completeness_checked"])
        self.assertEqual(record["verifier"], self.sys.user.address)
        self.assertEqual(self.sys.chain.call("stats", {})["verified"], 1)

    def test_plaintext_not_on_cloud(self):
        blobs = b"".join(p.read_bytes() for p in (self.tmp / "cloud" / "blobs").iterdir())
        index = (self.tmp / "cloud" / "index.json").read_bytes()
        for term in ("糖尿病", "信用卡", "视网膜病变"):
            self.assertNotIn(term.encode("utf-8"), blobs)
        self.assertNotIn(b"2\xe5\x9e\x8b\xe7\xb3\x96\xe5\xb0\xbf\xe7\x97\x85", index)


class TestAccessControl(SystemTestBase):
    def test_unauthorized_user_denied(self):
        intruder = self.sys.new_user()
        with self.assertRaises(PermissionError):
            self.sys.cloud.search(intruder.trapdoor("糖尿病"))

    def test_grant_then_revoke(self):
        intruder = self.sys.new_user()
        self.sys.owner.grant(intruder.address, intruder.kem_pub)
        self.assertTrue(intruder.search("糖尿病")["verification"]["ok"])
        self.sys.owner.revoke(intruder.address)
        with self.assertRaises(PermissionError):
            self.sys.cloud.search(intruder.trapdoor("糖尿病"))


class TestTamperDetection(SystemTestBase):
    def test_truncated_result_rejected(self):
        bundle = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")
        bad = CloudServer.tamper_truncate_bundle(bundle, keep=1)
        verdict = self.sys.user.verify(bad)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["completeness"], "failed")
        self.assertIn("漏返回", verdict["reasons"][0])

    def test_dropped_posting_rejected(self):
        victim = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")["hits"][0]
        self.sys.cloud.tamper_drop_posting(victim)
        verdict = self.sys.user.verify(self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full"))
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("篡改" in r or "Merkle" in r for r in verdict["reasons"]))

    def test_forged_root_rejected(self):
        payload = self.sys.cloud.get_index()
        payload["root"] = "ab" * 32
        self.sys.cloud.tamper_forge_index(payload)
        verdict = self.sys.user.verify(self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full"))
        self.assertFalse(verdict["ok"])
        self.assertIn("不一致", verdict["reasons"][0])

    def test_forged_hits_rejected_by_contract(self):
        bundle = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")
        bundle["hits"] = bundle["hits"] + ["deadbeef" * 4]
        verdict = self.sys.user.verify(bundle)
        self.assertFalse(verdict["ok"])
        receipt = verdict["chain_receipt"]
        self.assertTrue(receipt["success"])                    # 交易上链留证
        self.assertFalse(receipt["return"])                    # 但合约判定验证不通过
        self.assertEqual(receipt["events"][0]["event"], "SearchRejected")

    def test_replay_rejected(self):
        bundle = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")
        first = self.sys.user.verify(bundle)
        self.assertTrue(first["ok"])
        second = self.sys.user.verify(bundle)          # 同一 request_id 再交一次
        self.assertFalse(second["ok"])
        self.assertIn("重复", second["chain_receipt"]["error"])


class TestVerificationModes(SystemTestBase):
    def test_digest_mode_cannot_check_completeness(self):
        result = self.sys.user.search("糖尿病", limit=5, verify_mode="digest")
        self.assertEqual(result["verification"]["completeness"], "unchecked")
        self.assertFalse(result["verification"]["ok"])   # 合约拒绝无倒排列表的应答

    def test_expansion_improves_recall(self):
        self.sys.user.settings.expansion_enabled = False
        strict = self.sys.user.search("高血糖", limit=10)
        self.sys.user.settings.expansion_enabled = True
        expanded = self.sys.user.search("高血糖", limit=10)
        self.assertGreaterEqual(len(expanded["bundle"]["hits"]), len(strict["bundle"]["hits"]))


class TestChainIntegrity(unittest.TestCase):
    def test_block_tamper_detected(self):
        tmp = Path(tempfile.mkdtemp(prefix="se-chain-"))
        try:
            chain = SimChain(tmp / "c.json", difficulty=1)
            from se.crypto.ecdsa import KeyPair
            from se.chain.sim_chain import ChainClient
            client = ChainClient(chain, KeyPair())
            client.commit_index(client.address, "aa" * 32, 1, 10, 20)
            self.assertTrue(chain.verify_chain()["ok"])
            chain.blocks[1]["tx_ids"] = []
            self.assertFalse(chain.verify_chain()["ok"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
