"""Exercise the real HTTP services in a disposable copy, never touching the demo DB."""
import base64
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class DeliveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for name in ("se", "data", "webapp"):
            shutil.copytree(Path(__file__).resolve().parents[1] / name, cls.root / name,
                            ignore=shutil.ignore_patterns("__pycache__"))
        cls.cloud = port()
        cls.start("cloud_api", cls.cloud, "start")
        cls.client = port()
        cls.start("client_api", cls.client, f"http://127.0.0.1:{cls.cloud}")

    @classmethod
    def start(cls, name, number, arg):
        proc = subprocess.Popen([sys.executable, "-X", "utf8", "-c",
                                 "import sys,os,runpy;sys.path.insert(0,os.getcwd());"
                                 "runpy.run_module(sys.argv.pop(1),run_name='__main__')",
                                 "webapp." + name, arg, str(number)], cwd=cls.root, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        cls.addClassCleanup(proc.wait, 10)
        cls.addClassCleanup(proc.terminate)
        for _ in range(160):
            if proc.poll() is not None:
                raise RuntimeError(name)
            try:
                cls.call("health", number=number)
                return
            except OSError:
                time.sleep(.2)
        raise TimeoutError(name)

    @classmethod
    def call(cls, route, data=None, method=None, number=None):
        req = urllib.request.Request(f"http://127.0.0.1:{number or cls.client}/api/{route}",
                                     json.dumps(data).encode() if data is not None else None,
                                     {"Content-Type": "application/json"}, method=method)
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    def test_search_and_cipher_delivery(self):
        for enabled, count in [(False, 2), (True, 5), (False, 2)]:
            r = self.call("search", {"query": "视网膜病变", "expansion": enabled})
            self.assertEqual(len(r["documents"]), count)
            self.assertTrue(r["verification"]["ok"])
            self.assertIs(r["verification"]["receipt"]["return"], True)
            self.assertEqual(len(r["trapdoor"]["tags"]), 9 if enabled else 1)
            self.assertNotIn("视网膜病变", json.dumps(r["trapdoor"], ensure_ascii=False))
            for d in r["documents"]:
                blob = base64.b64decode(self.call("doc/" + d["doc_id"], number=self.cloud)["blob"])
                self.assertEqual(hashlib.sha256(blob).hexdigest(), d["cipher_sha256"])
                self.assertEqual(len(blob), d["cipher_bytes"])
                self.assertNotIn(d["text"].encode(), blob)

    def test_budgeted_http_query(self):
        data = {"query": "视网膜病变", "expansion": True, "budget": 2, "rerank": True, "limit": 2}
        r = self.call("search", data)
        self.assertTrue(r["verification"]["ok"])
        self.assertTrue(r["selection"]["reranked"])
        self.assertEqual(len(r["trapdoor"]["tags"]), 3)
        self.assertEqual(len(r["documents"]), 2)
        for doc in r["documents"]:
            self.assertEqual(doc["match"]["original"], ["视网膜病变"])
        for bad in ({"budget": -2}, {"rerank": "false"}):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                self.call("search", {**data, **bad})
            self.assertEqual(caught.exception.code, 400)

    def test_update_and_grants(self):
        user = self.call("users", {"name": "reader"})["user"]["address"]
        doc = self.call("search", {"query": "糖尿病"})["documents"][0]
        self.call("grant", {"user": user, "doc_ids": [doc["doc_id"]]})
        data = {"filename": "验收样例.txt", "text": "糖尿病 检索实验"}
        docs = self.call("docs", data)["documents"]
        item = next(d for d in docs if d["filename"] == data["filename"])
        route = "docs/" + item["doc_id"]
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.call("docs", data)
        self.assertEqual(error.exception.code, 400)
        self.call(route, {"text": "糖尿病 更新记录"}, "PUT")
        r = self.call("search", {"query": "糖尿病", "user": user, "limit": 20})
        self.assertEqual([d["doc_id"] for d in r["documents"]], [doc["doc_id"]])
        self.assertIn(item["doc_id"], [d["doc_id"] for d in r["denied"]])
        full = self.call("search", {"query": "糖尿病", "limit": 20})
        self.assertIn("糖尿病 更新记录", [d["text"].strip() for d in full["documents"]])
        self.call("revoke", {"user": user})
        self.assertEqual(len(self.call(route, method="DELETE")["documents"]), 12)
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.call("search", {"query": "糖尿病", "user": user})
        self.assertEqual(error.exception.code, 403)


class SnapshotTest(unittest.TestCase):
    def test_restore_with_and_without_model(self):
        import sqlite3
        from unittest.mock import patch
        from contextlib import closing, redirect_stdout
        from io import StringIO
        from webapp import backup
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp)
            model = root / "models" / "cooc.json"
            model.parent.mkdir()
            with closing(sqlite3.connect(root / "client.db")) as db:
                db.execute("CREATE TABLE documents_plain(text TEXT)")
                db.execute("INSERT INTO documents_plain VALUES ('糖尿病 血糖 视网膜病变')")
                db.commit()
            with patch.object(backup, "DATA", root), patch.object(backup, "BACKUP_DIR", root / "copies"):
                legacy = backup.snapshot("legacy")
                model.write_text('{"v":123}', encoding="utf8")
                current = backup.snapshot()
                backup.restore(legacy, force=True)
                self.assertIn("糖尿病", json.loads(model.read_text(encoding="utf8"))["terms"])
                backup.restore(current, force=True)
                self.assertEqual(json.loads(model.read_text(encoding="utf8")), {"v": 123})
