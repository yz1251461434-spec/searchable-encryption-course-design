"""索引压缩（差分 + Elias-Fano）测试。"""

from __future__ import annotations

import json
import random
import shutil
import tempfile
import unittest
from pathlib import Path

from se.index.compression import (build_docno_map, compress_payload, decompress_payload,
                                  delta_decode, delta_encode, elias_fano_decode,
                                  elias_fano_encode, measure, pack_posting,
                                  unpack_posting, varint_decode, varint_encode,
                                  varint_pack, varint_unpack)
from tests.helpers import System


class TestVarint(unittest.TestCase):
    def test_roundtrip_many_values(self):
        for value in [0, 1, 127, 128, 255, 300, 65535, 2 ** 32, 2 ** 63]:
            blob = varint_encode(value)
            decoded, pos = varint_decode(blob)
            self.assertEqual(decoded, value)
            self.assertEqual(pos, len(blob))

    def test_truncated_input(self):
        with self.assertRaises(ValueError):
            varint_decode(b"\x80")

    def test_delta_roundtrip(self):
        values = sorted(random.sample(range(1, 100000), 200))
        self.assertEqual(delta_decode(delta_encode(values)), values)
        self.assertEqual(varint_unpack(varint_pack(values)), values)


class TestEliasFano(unittest.TestCase):
    def test_random_roundtrip(self):
        random.seed(2026)
        for _ in range(60):
            n = random.randint(1, 60)
            values = sorted(random.sample(range(0, 5000), n))
            self.assertEqual(elias_fano_decode(elias_fano_encode(values)), values)

    def test_edge_cases(self):
        for values in ([0], [0, 1], [0, 1, 2, 3], [5, 100, 1000, 65535], list(range(0, 300, 3))):
            self.assertEqual(elias_fano_decode(elias_fano_encode(values)), values)

    def test_rejects_unsorted(self):
        with self.assertRaises(ValueError):
            elias_fano_encode([3, 1, 2])

    def test_dense_ids_compress_well(self):
        values = list(range(0, 4000, 4))            # 1000 个稠密文档号
        packed = elias_fano_encode(values)
        naive = len(values) * 16                    # 每个 docId 16 字节
        self.assertLess(len(packed) * 8, naive * 8)
        self.assertLess(len(packed) / len(values), 2.0)   # 每值 < 2 字节


class TestPostingPack(unittest.TestCase):
    def test_roundtrip_with_tf(self):
        ids = [f"{i:032x}" for i in range(50)]
        docno = build_docno_map(ids)
        rev = [""] * len(docno)
        for d, n in docno.items():
            rev[n] = d
        docs = {ids[3]: 2, ids[10]: 1, ids[49]: 7}
        packed = pack_posting(docs, docno)
        self.assertEqual(unpack_posting(packed, rev), docs)

    def test_empty_posting(self):
        self.assertEqual(unpack_posting(pack_posting({}, {}), []), {})


class TestPayloadCompression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.sys = System(cls.tmp / "comp")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_roundtrip_is_lossless(self):
        payload = self.sys.owner.index.to_payload()
        restored = decompress_payload(compress_payload(payload))
        self.assertEqual(json.dumps(restored, sort_keys=True), json.dumps(payload, sort_keys=True))

    def test_cloud_stores_smaller_and_reads_back(self):
        sizes = self.sys.cloud.index_sizes
        self.assertTrue(sizes["stored"] > 0)
        self.assertLess(sizes["stored"], sizes["raw"])
        self.assertEqual(self.sys.cloud.load_index().root, self.sys.owner.index.root)
        self.assertEqual(self.sys.cloud.load_index().epoch, self.sys.owner.index.epoch)

    def test_measure_reports_posting_compression(self):
        stats = measure(self.sys.owner.index.to_payload())
        self.assertLess(stats["posting_bytes_packed"], stats["posting_bytes_raw_est"])
        self.assertLess(stats["ratio"], 1.0)
        self.assertLess(stats["bits_per_posting"], 160)

    def test_decompressed_leaf_matches(self):
        payload = self.sys.owner.index.to_payload()
        restored = decompress_payload(compress_payload(payload))
        for tag, entry in restored["entries"].items():
            self.assertIn("leaf", entry)
            self.assertEqual(entry["leaf"], payload["entries"][tag]["leaf"])


if __name__ == "__main__":
    unittest.main()
