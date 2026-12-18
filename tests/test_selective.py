"""Query budget, authenticated ranking and verification boundaries."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from experiments.bench import load_corpus
from se.expansion.selective import fuse_verified, select_terms
from tests.helpers import System


class SelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.user = System(Path(tmp.name), docs=load_corpus()).user

    def test_budget_is_shared_and_preserves_all_bases(self):
        for mode in ("AND", "OR"):
            for budget in (0, 1, 2, 4):
                trap, plan, groups, possible = self.user._prepare("糖尿病 血糖", mode, budget)
                bases = {g["base"] for g in groups}
                self.assertEqual(len(bases), 2)
                self.assertLessEqual(len(trap["tags"]), len(bases) + budget)
                self.assertEqual(len(trap["tags"]), len(set(trap["tags"])))
                self.assertGreaterEqual(possible, len(trap["tags"]))
                self.assertTrue(bases <= {p["term"] for p in plan})
                if not budget:
                    self.assertTrue(all(len(g) == 1 for g in trap["groups"]))
                for word in ("weight", "term", *bases):
                    self.assertNotIn(word, json.dumps(trap, ensure_ascii=False))

    def test_bad_budgets_never_reach_search(self):
        with patch.object(self.user.cloud, "search") as cloud:
            for invalid in (True, -1, 65, 1.5, "2"):
                with self.assertRaises(ValueError):
                    self.user.search("逾期", budget=invalid)
            cloud.assert_not_called()

    def test_and_or_use_group_membership_not_just_one_original(self):
        for mode in ("AND", "OR"):
            r = self.user.search("视网膜病变 血糖", mode=mode, budget=4, rerank=True)
            self.assertTrue(r["verification"]["ok"])
            self.assertTrue(r["order"])
            for row in r["ranking"].values():
                need = 2 if mode == "AND" else 1
                self.assertEqual(row["original_rank"] is not None, len(row["original"]) >= need)
        with self.assertRaises(ValueError):
            self.user.search("逾期", mode="XOR")

    def test_round_robin_without_vectors(self):
        groups = [{"base": w, "candidates": [{"term": t, "weight": 1}
                  for t in (w, w + "a", w + "b")]} for w in ("x", "y")]
        selected, total = select_terms(groups, type("Empty", (), {"expanders": []})(), 2)
        self.assertEqual(total, 6)
        self.assertEqual([len(g["candidates"]) for g in selected], [2, 2])

    def test_reranks_before_limiting_and_keeps_receipt(self):
        r = self.user.search("视网膜病变", budget=2, rerank=True, limit=2)
        self.assertTrue(r["verification"]["ok"])
        self.assertTrue(r["verification"]["chain_receipt"]["return"])
        self.assertEqual(len(r["order"]), 4)
        self.assertCountEqual(r["order"], r["bundle"]["hits"])
        self.assertEqual(r["order"][:2], [d["doc_id"] for d in r["documents"]])
        self.assertTrue(all("视网膜病变" in d["text"] for d in r["documents"]))
        self.assertEqual(r["selection"]["sent"], 3)
        self.assertEqual(r["selection"]["available"], 9)

    def test_fusion_ignores_unverified_cloud_scores_and_order(self):
        r = self.user.search("视网膜病变", rerank=True)
        bundle = r["bundle"]
        altered = dict(bundle, hits=list(reversed(bundle["hits"])), scores={})
        order, details = fuse_verified(altered, self.user.expand_query("视网膜病变"))
        self.assertEqual(order, r["order"])
        self.assertEqual(details, r["ranking"])
        self.assertEqual(bundle["hits"], self.user.search("视网膜病变")["order"])

    def test_substituted_query_or_duplicate_entry_rejected(self):
        original = self.user.cloud.search
        for field in ("request_id", "mode", "groups", "tags", "index_version", "entries"):
            def wrong(trapdoor, mode):
                result = original(trapdoor, mode)
                if field == "entries":
                    result["entries"].append(result["entries"][0])
                else:
                    result[field] = None
                return result
            with self.subTest(field=field), patch.object(self.user.cloud, "search", wrong), \
                    patch.object(self.user, "decrypt") as decrypt, self.assertRaises(ValueError):
                self.user.search("逾期", rerank=True)
            decrypt.assert_not_called()

    def test_failed_contract_blocks_ranking_and_download(self):
        with patch.object(self.user.client, "verify_result", return_value={"success": True, "return": False}), \
                patch("se.user.fuse_verified") as rank, patch.object(self.user.cloud, "download") as download:
            r = self.user.search("逾期", budget=2, rerank=True)
        self.assertFalse(r["selection"]["reranked"])
        self.assertFalse(r["verification"]["ok"])
        self.assertEqual(r["documents"], [])
        rank.assert_not_called()
        download.assert_not_called()
