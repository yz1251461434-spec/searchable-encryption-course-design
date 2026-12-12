import unittest
from experiments.leakage import bucket, profile
from experiments.bench import experiment_expansion, expansion_table
from pathlib import Path
from tempfile import TemporaryDirectory


class LeakageTests(unittest.TestCase):
    def test_padding(self):
        self.assertEqual([bucket(n, "二次幂") for n in range(6)], [0, 1, 2, 4, 4, 8])
        self.assertEqual(profile([1, 3], "四槽对齐"), (1, 8, 2, 0))
        self.assertEqual(profile([1, 3], "原始"), (2, 4, 1, 1))

    def test_expansion_report(self):
        with TemporaryDirectory() as tmp:
            rows = experiment_expansion(Path(tmp))
        self.assertGreater(rows[1]["tags"], rows[0]["tags"])
        self.assertIn("标签总次数", expansion_table(rows))
        self.assertIn("四槽对齐", rows[0]["report"])
