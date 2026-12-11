"""词典自动挖掘（频次 + 互信息 + 左右熵）测试。"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from se.index.lexicon_mining import (Candidate, load_corpus, merge_into_lexicon, mine,
                                     write_lexicon)
from se.index.tokenizer import Tokenizer

CORPUS = [
    "糖尿病视网膜病变是糖尿病常见并发症，糖尿病视网膜病变需要定期眼底检查。",
    "该客户申请消费贷，交易监控触发规则，交易监控发现异常交易。",
    "交易监控系统对可疑交易打分，交易监控覆盖全部渠道。",
    "糖尿病视网膜病变患者应控制血糖，糖尿病视网膜病变随访很重要。",
    "眼底检查可发现糖尿病视网膜病变，眼底检查建议每年一次。",
]


class TestMining(unittest.TestCase):
    def test_finds_repeated_domain_terms(self):
        cands = mine(CORPUS, min_freq=2, min_mi=0.5, min_entropy=0.3, top_k=50)
        words = {c.word for c in cands}
        self.assertIn("交易监控", words)
        self.assertIn("眼底检查", words)

    def test_respects_existing_lexicon(self):
        existing = {"交易监控", "眼底检查"}
        cands = mine(CORPUS, min_freq=2, min_mi=0.5, min_entropy=0.3, top_k=50,
                     existing=existing)
        words = {c.word for c in cands}
        self.assertFalse(words & existing)

    def test_frequency_threshold_filters(self):
        cands = mine(CORPUS, min_freq=5, min_mi=0.0, min_entropy=0.0, top_k=50)
        self.assertTrue(all(c.freq >= 5 for c in cands))

    def test_boundary_stopchars_excluded(self):
        cands = mine(CORPUS, min_freq=2, min_mi=0.0, min_entropy=0.0, top_k=200)
        for cand in cands:
            self.assertNotIn(cand.word[0], set("的了和是在有与及或等"))
            self.assertNotIn(cand.word[-1], set("的了和是在有与及或等"))

    def test_scores_are_ordered(self):
        cands = mine(CORPUS, min_freq=2, min_mi=0.5, min_entropy=0.3, top_k=50)
        scores = [c.score for c in cands]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_candidate_serialization(self):
        cand = Candidate(word="血糖", freq=3, mi=2.5, entropy=1.2, score=9.0)
        self.assertEqual(cand.to_dict()["word"], "血糖")


class TestLexiconMerge(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_write_and_merge(self):
        cands = [Candidate("交易监控", 5, 3.0, 1.0, 20.0),
                 Candidate("眼底检查", 4, 3.0, 1.0, 18.0)]
        path = write_lexicon([c.word for c in cands], self.tmp / "mined.txt")
        self.assertTrue(path.exists())
        base = self.tmp / "lexicon.txt"
        base.write_text("糖尿病\n", encoding="utf-8")
        self.assertEqual(merge_into_lexicon(cands, base), 2)
        self.assertEqual(merge_into_lexicon(cands, base), 0)     # 幂等
        self.assertIn("交易监控", base.read_text(encoding="utf-8"))

    def test_tokenizer_uses_extra_lexicon(self):
        curated = write_lexicon(["交易", "监控", "客户"], self.tmp / "extra.txt")
        plain = Tokenizer(lexicon=["申请"])
        enriched = Tokenizer(lexicon=["申请"], extra_files=[curated])
        text = "客户申请交易监控"
        self.assertNotEqual(plain.terms(text), enriched.terms(text))
        self.assertIn("客户", enriched.terms(text))
        self.assertIn("交易", enriched.terms(text))

    def test_load_corpus_reads_dir(self):
        d = self.tmp / "corpus"
        d.mkdir()
        (d / "a.txt").write_text("糖尿病", encoding="utf-8")
        (d / "b.txt").write_text("血糖", encoding="utf-8")
        self.assertEqual(len(load_corpus([d])), 2)


if __name__ == "__main__":
    unittest.main()
