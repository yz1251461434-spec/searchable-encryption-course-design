"""KEM 细粒度授权测试。"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from se.crypto.ecdsa import KeyPair
from se.crypto.kem import capsule_fingerprint, decapsulate, encapsulate, new_dek
from se.kem import DocKeyring
from tests.helpers import SAMPLE_DOCS, System


class TestKEMPrimitive(unittest.TestCase):
    def test_roundtrip(self):
        alice = KeyPair()
        dek = new_dek()
        cap = encapsulate(alice.pub_hex, dek, aad=b"doc-1")
        self.assertEqual(decapsulate(cap, alice.priv_hex, aad=b"doc-1"), dek)

    def test_wrong_recipient_rejected(self):
        alice, bob = KeyPair(), KeyPair()
        cap = encapsulate(alice.pub_hex, new_dek(), aad=b"doc-1")
        with self.assertRaises(ValueError):
            decapsulate(cap, bob.priv_hex, aad=b"doc-1")

    def test_aad_binding(self):
        alice = KeyPair()
        cap = encapsulate(alice.pub_hex, new_dek(), aad=b"doc-1")
        with self.assertRaises(ValueError):
            decapsulate(cap, alice.priv_hex, aad=b"doc-2")

    def test_ciphertext_tamper(self):
        alice = KeyPair()
        cap = encapsulate(alice.pub_hex, new_dek(), aad=b"doc-1")
        raw = bytearray.fromhex(cap["ct"])
        raw[3] ^= 0x01
        bad = {**cap, "ct": raw.hex()}
        with self.assertRaises(ValueError):
            decapsulate(bad, alice.priv_hex, aad=b"doc-1")

    def test_capsules_are_randomized(self):
        alice = KeyPair()
        dek = new_dek()
        c1 = encapsulate(alice.pub_hex, dek)
        c2 = encapsulate(alice.pub_hex, dek)
        self.assertNotEqual(c1["ct"], c2["ct"])          # 每次封装不同，防重放识别
        self.assertNotEqual(capsule_fingerprint(c1), capsule_fingerprint(c2))


class TestKeyring(unittest.TestCase):
    def test_wrap_and_unwrap_subset(self):
        a, b = KeyPair(), KeyPair()
        ring = DocKeyring()
        dek1 = ring.create("doc-1")
        ring.create("doc-2")
        self.assertEqual(ring.wrap(a.address, a.pub_hex, ["doc-1"]), 1)
        self.assertEqual(ring.unwrap("doc-1", a.address, a.priv_hex), dek1)
        self.assertIsNone(ring.unwrap("doc-2", a.address, a.priv_hex))
        self.assertEqual(ring.stats()["capsules"], 1)

    def test_public_bundle_has_no_keys(self):
        ring = DocKeyring()
        ring.create("doc-1")
        ring.wrap(KeyPair().address, KeyPair().pub_hex)
        bundle = ring.public_bundle()
        self.assertNotIn("deks", bundle)
        self.assertEqual(len(bundle["capsules"]), 1)

    def test_revoke_removes_capsules(self):
        ring = DocKeyring()
        user = KeyPair()
        ring.create("doc-1")
        ring.wrap(user.address, user.pub_hex)
        self.assertEqual(ring.revoke(user.address), 1)
        self.assertIsNone(ring.capsule("doc-1", user.address))


class TestFineGrainedAccess(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.sys = System(cls.tmp / "fine")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_owner_keyring_not_on_cloud(self):
        bundle = self.sys.cloud.get_keyring()
        self.assertNotIn("deks", bundle["capsules"] if "deks" in bundle else {})
        self.assertNotIn("deks", bundle)
        for doc_caps in bundle["capsules"].values():
            for cap in doc_caps.values():
                self.assertIn("eph", cap)
                self.assertIn("ct", cap)

    def test_limited_user_can_only_open_granted_docs(self):
        owner = self.sys.owner
        docs = {r.filename: r.doc_id for r in owner.records}
        granted_name = "a_糖尿病门诊.txt"
        granted = [docs[granted_name]]

        bob = self.sys.new_user("bob")
        owner.grant(bob.address, bob.kem_pub, doc_ids=granted)

        result = bob.search("糖尿病", limit=10, submit_onchain=False)
        self.assertTrue(result["verification"]["ok"])
        self.assertTrue(result["documents"], "至少应能解开被授权的那一篇")
        for doc in result["documents"]:
            self.assertEqual(doc["filename"], granted_name)
            self.assertTrue(doc["kem"])
        # 命中的其他文档应当被拒绝，而不是报错
        self.assertTrue(result["denied_docs"])

        # 即使直接把别人的密文给它，也解不开
        other_doc = docs["b_糖尿病肾病.txt"]
        with self.assertRaises(PermissionError):
            bob._open_document(other_doc, self.sys.cloud.get_document(other_doc))

    def test_revoke_kills_decryption(self):
        owner = self.sys.owner
        docs = {r.filename: r.doc_id for r in owner.records}
        carol = self.sys.new_user("carol")
        owner.grant(carol.address, carol.kem_pub)
        self.assertIsNotNone(self.sys.cloud.get_capsule(docs["a_糖尿病门诊.txt"], carol.address))

        owner.revoke(carol.address)
        self.assertIsNone(self.sys.cloud.get_capsule(docs["a_糖尿病门诊.txt"], carol.address))
        with self.assertRaises(PermissionError):
            carol._open_document(docs["a_糖尿病门诊.txt"],
                                 self.sys.cloud.get_document(docs["a_糖尿病门诊.txt"]))

    def test_grant_requires_kem_pub(self):
        dave = self.sys.new_user("dave")
        with self.assertRaises(ValueError):
            self.sys.owner.grant(dave.address)


if __name__ == "__main__":
    unittest.main()
