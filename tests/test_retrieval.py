"""Numerical checks for the small E9 benchmark."""
import unittest
from experiments.retrieval import ndcg3, summary


class MetricsTests(unittest.TestCase):
    def test_tied_block_crossing_cutoff_is_averaged(self):
        tied = {x: 1 for x in "abcd"}
        self.assertAlmostEqual(ndcg3(tied, {"d"}), (1 + 1 / 1.584962500721156 + .5) / 4)
        self.assertAlmostEqual(ndcg3(tied, {"d"}), ndcg3(tied, {"a"}))

    def test_macro_gain_and_micro_counts(self):
        rows = [("A", 2, 2, 1, 1, 1, "01、02"), ("B", 3, 0, 0, 3, 0, "无")]
        tags, hits, tp, p, r, f, gain = summary(rows)
        self.assertEqual((tags, hits, tp, p, r, gain), (5, 2, 1, .5, .25, .5))
        self.assertAlmostEqual(f, 1 / 3)
        self.assertEqual(ndcg3({}, {"a"}), 0.0)
        self.assertEqual(ndcg3({"a": 5, "b": 0}, {"a"}), 1.0)
