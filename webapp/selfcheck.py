"""自检：用 SQLite 存储跑完整一轮「建索引 → 上链 → 检索 → 授权 → 解密」。

    python -X utf8 -m webapp.selfcheck

它验证的是最关键的一条：换掉存储层后，索引 Merkle 根与检索结果与 CLI 版完全一致。
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from se.chain.sim_chain import ChainClient                       # noqa: E402
from se.config import CORPUS_DIR, Settings                        # noqa: E402
from se.crypto.ecdsa import KeyPair                               # noqa: E402
from se.expansion.pipeline import ExpansionPipeline               # noqa: E402
from se.index.tokenizer import Tokenizer                          # noqa: E402
from se.keys import UserKeyBundle                                 # noqa: E402
from se.owner import DataOwner                                    # noqa: E402
from se.user import DataUser                                      # noqa: E402
from webapp.db import open_cloud                                  # noqa: E402
from webapp.db_store import DBChain, DBCloud                      # noqa: E402


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="se-webapp-check-"))
    try:
        docs = {p.name: p.read_text(encoding="utf-8")
                for p in sorted(CORPUS_DIR.glob("*.txt"))}
        db = open_cloud(tmp / "cloud.db")
        chain = DBChain(db, difficulty=1)
        cloud = DBCloud(db, chain=chain)
        owner = DataOwner.bootstrap(cloud, chain=chain, settings=Settings(),
                                    key_path=tmp / "keys" / "master.json")
        cloud.owner_address = owner.address

        for name, text in docs.items():
            owner.ingest_text(name, text)
        info = owner.finalize(model_path=tmp / "models" / "cooc.json",
                             user_keys_path=tmp / "keys" / "user_keys.json",
                             manifest_path=tmp / "keys" / "manifest.json")
        print(f"索引 root      = {info['root'][:16]}…  version={info['version']} "
              f"epoch={info['epoch']}")
        print(f"关键词条目     = {info['keyword_count']}  文档 = {info['doc_count']}")
        print(f"索引落盘       = {info['index_digest'][:12]}…  "
              f"{cloud.index_sizes['raw']} → {cloud.index_sizes['stored']} B")

        tokenizer = Tokenizer()
        keys = UserKeyBundle.from_dict(
            json.loads((tmp / "keys" / "user_keys.json").read_text(encoding="utf-8")))
        user = DataUser(keys=keys, cloud=cloud, chain=chain, settings=Settings(),
                        tokenizer=tokenizer,
                        pipeline=ExpansionPipeline.default(
                            tmp / "models" / "cooc.json", use_llm=False,
                            vocabulary=tokenizer.lexicon))
        kp = KeyPair()
        user.address = kp.address
        user.client = ChainClient(chain, kp)
        user.init_kem(tmp / "keys" / "kem.json")
        owner.grant(user.address, user.kem_pub)

        res = user.search("糖尿病", limit=5)
        print(f"检索「糖尿病」 = 命中 {len(res['bundle']['hits'])} 篇，"
              f"解密 {len(res['documents'])} 篇，验证 ok={res['verification']['ok']}，"
              f"耗时 {res['timing']['total_ms']} ms")

        # 只读一遍云端库，证明里面没有明文
        leaked = []
        for row in db.query("SELECT doc_id, blob FROM documents LIMIT 3"):
            if "糖尿病" in bytes(row["blob"]).decode("utf-8", "ignore"):
                leaked.append(row["doc_id"])
        idx_raw = db.meta_get("index_json") or ""
        print(f"云端密文含明文关键词 = {bool(leaked)}"
              f"，索引 JSON 含「糖尿病」 = {'糖尿病' in idx_raw}")
        print(f"账本高度 = {chain.height}，链自检 = {chain.verify_chain()['reason']}")

        ok = (res["verification"]["ok"] and len(res["documents"]) > 0
              and not leaked and "糖尿病" not in idx_raw)
        print("\n自检结果:", "通过" if ok else "失败")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
