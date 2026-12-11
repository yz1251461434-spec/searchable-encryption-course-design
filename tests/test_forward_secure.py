"""前向安全 SSE 测试：密钥演进与历史陷门重放。"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from se.index.inverted_index import epoch_key, keyword_tag
from tests.helpers import SAMPLE_DOCS, System


class TestEpochKeyChain(unittest.TestCase):
    def test_epoch_zero_is_original_key(self):
        k = b"\x01" * 32
        self.assertEqual(epoch_key(k, 0), k)

    def test_keys_are_distinct_and_deterministic(self):
        k = b"\x02" * 32
        keys = [epoch_key(k, i) for i in range(5)]
        self.assertEqual(len(set(keys)), 5)
        self.assertEqual(keys[3], epoch_key(k, 3))        # 确定性
        self.assertNotEqual(keyword_tag(k, "糖尿病", 0), keyword_tag(k, "糖尿病", 1))

    def test_key_evolution_is_one_way_in_practice(self):
        """第 t+1 代密钥与第 t 代不可互推：这里验证"换代会改变所有 tag"。"""
        k = b"\x03" * 32
        tag_t = keyword_tag(k, "血糖", 1)
        tag_next = keyword_tag(k, "血糖", 2)
        self.assertNotEqual(tag_t, tag_next)
        # 用第 2 代密钥算不出第 1 代的 tag（除非遍历，HKDF 不可逆）
        self.assertNotEqual(tag_t, keyword_tag(epoch_key(k, 2), "血糖", 0))


class TestReplayDefence(unittest.TestCase):
    """索引更新后，更新前签发的陷门必须失效。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sys = System(self.tmp / "fs")
        self.owner = self.sys.owner
        self.cloud = self.sys.cloud
        self.user = self.sys.user

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_old_trapdoor_rejected_after_update(self):
        old = self.user.trapdoor("糖尿病")
        self.assertEqual(old["epoch"], 0)
        self.assertTrue(self.cloud.search(old)["hits"])      # 更新前可用

        text = SAMPLE_DOCS["a_糖尿病门诊.txt"] + "\n复诊：血糖达标，继续胰岛素治疗。"
        info = self.owner.update_document("a_糖尿病门诊.txt", text,
                                          model_path=self.tmp / "models" / "m2.json",
                                          user_keys_path=self.tmp / "keys" / "u2.json")
        self.assertEqual(info["epoch"], 1)
        self.assertEqual(info["version"], 2)

        with self.assertRaises(PermissionError):
            self.cloud.search(old)

        new = self.user.trapdoor("糖尿病")
        self.assertEqual(new["epoch"], 1)
        result = self.user.search("糖尿病", limit=5)
        self.assertTrue(result["verification"]["ok"])
        self.assertTrue(any("复诊" in d["text"] for d in result["documents"]))

    def test_old_tags_are_gone_from_index(self):
        old = self.user.trapdoor("血糖")
        old_tags = set(old["tags"])
        text = SAMPLE_DOCS["a_糖尿病门诊.txt"] + "\n补充：每日监测血糖四次。"
        self.owner.update_document("a_糖尿病门诊.txt", text,
                                   model_path=self.tmp / "models" / "m2.json",
                                   user_keys_path=self.tmp / "keys" / "u2.json")
        index = self.cloud.load_index()
        self.assertEqual(index.epoch, 1)
        self.assertFalse(old_tags & set(index.entries), "旧代 tag 不应残留在新索引里")

    def test_epoch_is_committed_on_chain(self):
        text = SAMPLE_DOCS["a_糖尿病门诊.txt"] + "\n随访记录。"
        self.owner.update_document("a_糖尿病门诊.txt", text,
                                   model_path=self.tmp / "models" / "m2.json",
                                   user_keys_path=self.tmp / "keys" / "u2.json")
        commit = self.sys.chain.call("getIndexCommit", {"owner": self.owner.address})
        self.assertEqual(commit["epoch"], 1)
        self.assertEqual(commit["version"], 2)

    def test_decrypt_uses_new_document_key_after_update(self):
        """更新同时换 DEK：旧 capsule 解不开新密文。"""
        doc_id = [r.doc_id for r in self.owner.records if r.filename == "a_糖尿病门诊.txt"][0]
        old_capsule = self.cloud.get_capsule(doc_id, self.user.address)
        self.assertIsNotNone(old_capsule)

        text = SAMPLE_DOCS["a_糖尿病门诊.txt"] + "\n复诊：血糖达标。"
        self.owner.update_document("a_糖尿病门诊.txt", text,
                                   model_path=self.tmp / "models" / "m2.json",
                                   user_keys_path=self.tmp / "keys" / "u2.json")
        new_capsule = self.cloud.get_capsule(doc_id, self.user.address)
        self.assertNotEqual(old_capsule["ct"], new_capsule["ct"])

        from se.crypto.kem import decapsulate
        from se.crypto.primitives import unseal
        from se.kem import document_enc_key, document_mac_key

        old_dek = decapsulate(old_capsule, self.user.kem_priv, aad=doc_id.encode())
        blob = self.cloud.get_document(doc_id)
        with self.assertRaises(ValueError):
            unseal(document_enc_key(old_dek), document_mac_key(old_dek), blob,
                   aad=doc_id.encode())


if __name__ == "__main__":
    unittest.main()
