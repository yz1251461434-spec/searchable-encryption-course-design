"""SQLite 存储层回归测试：确认换库后协议行为与文件版一致。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from se.chain.sim_chain import ChainClient
from se.config import Settings
from se.crypto.ecdsa import KeyPair
from se.expansion.pipeline import ExpansionPipeline
from se.index.tokenizer import Tokenizer
from se.keys import UserKeyBundle
from se.owner import DataOwner
from se.user import DataUser
from webapp.db import open_cloud
from webapp.db_store import DBChain, DBCloud

DOCS = {
    "a_糖尿病门诊.txt": "门诊病历 2型糖尿病8年，空腹血糖9.8，合并视网膜病变，给予胰岛素治疗。",
    "b_信用卡逾期.txt": "信用卡账单逾期92天，欠款12800元，催收后上报征信。",
    "c_反洗钱.txt": "账户两周内大额转账37笔，呈拆分交易特征，提交可疑交易报告。",
}


class DBStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="se-db-"))
        self.db = open_cloud(self.tmp / "cloud.db")
        self.chain = DBChain(self.db, difficulty=1)
        self.cloud = DBCloud(self.db, chain=self.chain)
        self.owner = DataOwner.bootstrap(
            self.cloud, chain=self.chain, settings=Settings(),
            key_path=self.tmp / "keys" / "master.json")
        self.cloud.owner_address = self.owner.address
        for name, text in DOCS.items():
            self.owner.ingest_text(name, text)
        self.info = self.owner.finalize(
            model_path=self.tmp / "models" / "cooc.json",
            user_keys_path=self.tmp / "keys" / "user_keys.json",
            manifest_path=self.tmp / "keys" / "manifest.json")

        tokenizer = Tokenizer()
        keys = UserKeyBundle.from_dict(json.loads(
            (self.tmp / "keys" / "user_keys.json").read_text(encoding="utf-8")))
        self.user = DataUser(keys=keys, cloud=self.cloud, chain=self.chain,
                             settings=Settings(), tokenizer=tokenizer,
                             pipeline=ExpansionPipeline.default(
                                 self.tmp / "models" / "cooc.json", use_llm=False,
                                 vocabulary=tokenizer.lexicon))
        kp = KeyPair()
        self.user.address = kp.address
        self.user.client = ChainClient(self.chain, kp)
        self.user.init_kem(self.tmp / "keys" / "kem.json")
        self.owner.grant(self.user.address, self.user.kem_pub)

    def tearDown(self):
        import shutil
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_index_roundtrip(self):
        payload = self.cloud.get_index()
        self.assertEqual(payload["root"], self.info["root"])
        self.assertEqual(payload["meta"]["keyword_count"], self.info["keyword_count"])
        self.assertEqual(payload["epoch"], 0)

    def test_search_and_decrypt(self):
        res = self.user.search("糖尿病", limit=5)
        self.assertTrue(res["verification"]["ok"], res["verification"]["reasons"])
        self.assertTrue(res["documents"])
        self.assertIn("糖尿病", res["documents"][0]["text"])

    def test_cloud_has_no_plaintext(self):
        for row in self.db.query("SELECT blob FROM documents"):
            self.assertNotIn("糖尿病".encode("utf-8"), bytes(row["blob"]))
        self.assertNotIn("糖尿病", json.dumps(self.cloud.get_index(), ensure_ascii=False))
        self.assertNotIn("糖尿病", json.dumps(self.cloud.get_keyring(), ensure_ascii=False))

    def test_postings_detail_view(self):
        tag = self.db.scalar("SELECT tag FROM index_entries ORDER BY df DESC LIMIT 1")
        detail = self.cloud.entry_detail(tag)
        self.assertIsNotNone(detail)
        self.assertEqual(len(detail["docs"]), detail["df"])

    def test_update_bumps_epoch_and_invalidates_old_trapdoor(self):
        old = self.user.trapdoor("糖尿病")
        info = self.owner.update_document(
            "a_糖尿病门诊.txt", "更新后：改为达格列净联合缬沙坦，停用胰岛素。",
            model_path=self.tmp / "models" / "cooc.json",
            user_keys_path=self.tmp / "keys" / "user_keys.json")
        self.assertEqual(info["epoch"], 1)
        self.assertEqual(self.cloud.get_index()["epoch"], 1)
        with self.assertRaises(PermissionError):
            self.cloud.search(old)

        self.user.keys = UserKeyBundle.from_dict(json.loads(
            (self.tmp / "keys" / "user_keys.json").read_text(encoding="utf-8")))
        fresh = self.user.search("达格列净", limit=5)
        self.assertTrue(fresh["verification"]["ok"])
        self.assertTrue(any("达格列净" in d["text"] for d in fresh["documents"]))

    def test_delete_document(self):
        info = self.owner.delete_document(
            "b_信用卡逾期.txt",
            model_path=self.tmp / "models" / "cooc.json",
            user_keys_path=self.tmp / "keys" / "user_keys.json")
        self.assertEqual(info["doc_count"], len(DOCS) - 1)
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM documents"), len(DOCS) - 1)

    def test_chain_persisted_to_tables(self):
        self.assertGreaterEqual(self.chain.height, 2)
        self.assertGreater(self.db.scalar("SELECT COUNT(*) FROM blocks"), 0)
        self.assertGreater(self.db.scalar("SELECT COUNT(*) FROM txs"), 0)
        self.assertTrue(self.chain.verify_chain()["ok"])

    def test_reload_from_db(self):
        """重启后从库恢复：索引与账本一致。"""
        root = self.cloud.get_index()["root"]
        chain_height = self.chain.height
        self.db.close()
        db2 = open_cloud(self.tmp / "cloud.db")
        cloud2 = DBCloud(db2, chain=DBChain(db2, difficulty=1))
        self.assertEqual(cloud2.get_index()["root"], root)
        self.assertEqual(cloud2.chain.height, chain_height)
        db2.close()


if __name__ == "__main__":
    unittest.main()
