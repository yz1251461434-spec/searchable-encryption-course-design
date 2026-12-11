"""链下证明 / 链上常数验证测试。"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from se.chain.zk import (N, commit, commit_result, proof_size, result_value,
                         verify_cost_scalarmuls, verify_opening, verify_result_proof)
from tests.helpers import SAMPLE_DOCS, System


class TestPedersenOpening(unittest.TestCase):
    def test_valid_proof(self):
        payload = commit_result(["x" * 32], "root", "req")
        self.assertTrue(verify_result_proof(payload))
        from se.chain.zk import prove_opening
        commitment, r = commit(987654321)
        proof = prove_opening(987654321, r, commitment, b"ctx")
        self.assertTrue(verify_opening(commitment, proof, b"ctx"))

    def test_context_binding(self):
        value = 42
        commitment, r = commit(value)
        from se.chain.zk import prove_opening
        proof = prove_opening(value, r, commitment, b"ctx-A")
        self.assertTrue(verify_opening(commitment, proof, b"ctx-A"))
        self.assertFalse(verify_opening(commitment, proof, b"ctx-B"))

    def test_tampered_scalars_rejected(self):
        from se.chain.zk import prove_opening
        commitment, r = commit(7)
        proof = prove_opening(7, r, commitment, b"c")
        for field in ("e", "s1", "s2"):
            bad = dict(proof)
            bad[field] = f"{(int(proof[field], 16) + 1) % N:064x}"
            self.assertFalse(verify_opening(commitment, bad, b"c"), field)

    def test_opening_another_commitment_fails(self):
        from se.chain.zk import prove_opening
        c1, r1 = commit(100)
        c2, _ = commit(200)
        proof = prove_opening(100, r1, c1, b"ctx")
        self.assertFalse(verify_opening(c2, proof, b"ctx"))

    def test_value_matches_hits_digest(self):
        hits = ["a" * 32, "b" * 32]
        payload = commit_result(hits, "root", "req")
        self.assertEqual(payload["value_digest"], __import__("se.canon", fromlist=["digest"]).digest(sorted(hits)))
        self.assertEqual(int(payload["value_digest"], 16) % N, result_value(hits))

    def test_metadata_swap_rejected(self):
        payload = commit_result(["a" * 32], "root", "req")
        for field, value in (("value_digest", "00" * 32), ("root", "11" * 32),
                             ("request_id", "other")):
            self.assertFalse(verify_result_proof({**payload, field: value}), field)

    def test_cost_is_constant_and_small(self):
        small = commit_result(["a" * 32], "r", "q1")
        big = commit_result([f"{i:032x}" for i in range(500)], "r", "q2")
        self.assertEqual(verify_cost_scalarmuls(), 3)
        self.assertLess(proof_size(big) - proof_size(small), 200)   # 证明规模与结果数无关


class TestOnChainProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.sys = System(cls.tmp / "zk")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_proof_mode_accepted(self):
        result = self.sys.user.search("糖尿病", limit=3, onchain_mode="proof")
        self.assertTrue(result["verification"]["ok"])
        self.assertEqual(result["verification"]["onchain_mode"], "proof")
        receipt = result["verification"]["chain_receipt"]
        self.assertTrue(receipt["success"])
        self.assertEqual(receipt["events"][0]["event"], "ResultProofAccepted")
        record = self.sys.chain.call("getProof", {"request_id": result["bundle"]["request_id"]})
        self.assertTrue(record["ok"])
        self.assertFalse(record["fraud"])

    def test_full_mode_still_works(self):
        result = self.sys.user.search("糖尿病", limit=2, onchain_mode="full")
        self.assertTrue(result["verification"]["ok"])
        self.assertEqual(result["verification"]["chain_receipt"]["events"][0]["event"],
                         "SearchVerified")

    def test_invalid_proof_rejected(self):
        bundle = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")
        payload = commit_result(bundle["hits"], bundle["root"], bundle["request_id"])
        payload["proof"]["s1"] = "00" * 32
        receipt = self.sys.user.client.submit_proof(self.sys.user.keys.owner_address, payload)
        self.assertFalse(receipt["return"])
        self.assertEqual(receipt["events"][0]["event"], "ResultProofRejected")

    def test_honest_result_survives_challenge(self):
        result = self.sys.user.search("糖尿病", limit=3, onchain_mode="proof")
        b = result["bundle"]
        receipt = self.sys.user.client.challenge_result(
            b["request_id"], b["entries"], b["hits"], b["mode"], b["groups"])
        self.assertTrue(receipt["success"])
        self.assertEqual(receipt["events"][0]["event"], "ChallengeDismissed")
        self.assertFalse(receipt["return"])

    def test_fraud_is_proven(self):
        bundle = self.sys.cloud.search(self.sys.user.trapdoor("糖尿病"), "full")
        truncated = dict(bundle)
        truncated["hits"] = bundle["hits"][:1]
        payload = commit_result(truncated["hits"], truncated["root"], truncated["request_id"])
        self.sys.user.client.submit_proof(self.sys.user.keys.owner_address, payload)
        receipt = self.sys.user.client.challenge_result(
            truncated["request_id"], bundle["entries"], truncated["hits"],
            bundle["mode"], bundle["groups"])
        self.assertEqual(receipt["events"][0]["event"], "FraudProven")
        self.assertTrue(receipt["return"])

    def test_challenge_window(self):
        result = self.sys.user.search("糖尿病", limit=2, onchain_mode="proof")
        rid = result["bundle"]["request_id"]
        b = result["bundle"]
        self.sys.user.client.challenge_result(rid, b["entries"], b["hits"], b["mode"], b["groups"])
        again = self.sys.user.client.challenge_result(rid, b["entries"], b["hits"],
                                                      b["mode"], b["groups"])
        self.assertFalse(again["success"])          # 合约抛错：同一请求不能挑战两次
        self.assertIn("挑战过", again["error"])


if __name__ == "__main__":
    unittest.main()
