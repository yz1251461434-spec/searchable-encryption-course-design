"""过程可视化的回归测试：保证页面上显示的步骤都能解析到真实源码。

这个测试的价值在于「防漂移」：一旦有人重命名 se/ 下的函数，页面上的代码面板会
悄悄变成 "源码不可用"，而 UI 不会报错。这里把它变成红灯。
"""

from __future__ import annotations

import unittest
from pathlib import Path

from webapp.pipeline import FLOWS, describe

ROOT = Path(__file__).resolve().parent.parent


class PipelineSpecTest(unittest.TestCase):
    def test_two_flows_exist(self):
        self.assertEqual(set(FLOWS), {"search", "ingest"})

    def test_every_step_resolves_to_real_source(self):
        for flow in FLOWS:
            spec = describe(flow)
            self.assertEqual(len(spec["steps"]), len(FLOWS[flow]["steps"]))
            for step in spec["steps"]:
                with self.subTest(flow=flow, step=step["id"]):
                    self.assertTrue(step["code"], "代码为空")
                    self.assertFalse(step["code"].startswith("# 源码不可用"),
                                     f"{step['ref']} 解析失败")
                    self.assertGreaterEqual(step["line"], 1, "行号必须为真实起始行")
                    self.assertGreater(step["lines"], 0)
                    self.assertTrue((ROOT / step["file"]).exists(),
                                    f"文件不存在：{step['file']}")

    def test_steps_have_order_stage_and_output(self):
        for flow in FLOWS:
            spec = describe(flow)
            orders = [s["order"] for s in spec["steps"]]
            self.assertEqual(orders, list(range(1, len(orders) + 1)))
            for step in spec["steps"]:
                self.assertIn(step["stage"], {"客户端", "云端", "验证", "解密", "链上"})
                self.assertTrue(step["title"] and step["sub"] and step["out"])

    def test_search_flow_covers_pipeline(self):
        ids = [s["id"] for s in describe("search")["steps"]]
        for key in ("tokenize", "expand", "trapdoor", "tag",
                    "match", "bundle", "entries", "recompute", "onchain", "rank", "kem", "decrypt"):
            self.assertIn(key, ids)

    def test_long_functions_are_truncated_but_marked(self):
        for step in describe("search")["steps"]:
            if step["truncated"]:
                self.assertIn("省略", step["code"])
            self.assertLessEqual(len(step["code"].splitlines()), 92)

    def test_cached_between_calls(self):
        self.assertIs(describe("search"), describe("search"))

    def test_unknown_flow_falls_back_to_search(self):
        self.assertEqual(describe("nope")["flow"], "search")


if __name__ == "__main__":
    unittest.main()
