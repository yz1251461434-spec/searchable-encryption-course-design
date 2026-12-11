"""测试与实验共用的系统装配助手。"""

from __future__ import annotations

import json
from pathlib import Path

from se.chain.sim_chain import ChainClient, SimChain
from se.crypto.ecdsa import KeyPair
from se.cloud import CloudServer
from se.config import Settings
from se.expansion.pipeline import ExpansionPipeline
from se.index.tokenizer import Tokenizer
from se.keys import UserKeyBundle
from se.owner import DataOwner
from se.user import DataUser

SAMPLE_DOCS = {
    "a_糖尿病门诊.txt": "门诊病历 患者2型糖尿病8年，空腹血糖9.8mmol/L，合并糖尿病视网膜病变，给予胰岛素治疗。",
    "b_糖尿病肾病.txt": "住院记录 糖尿病肾病Ⅳ期，尿蛋白升高，肌酐186，需规律随访与血糖监测。",
    "c_信用卡逾期.txt": "信用卡账单逾期92天，欠款12800元，催收后上报征信，影响授信审批。",
    "d_反洗钱.txt": "账户两周内大额转账37笔，呈拆分交易特征，提交可疑交易报告并冻结账户。",
    "e_风控模型.txt": "实时评分模型基于机器学习，欺诈交易召回率86%，规则引擎拦截高分交易。",
}


class System:
    def __init__(self, base: Path, settings: Settings | None = None,
                 docs: dict | None = None, grant: bool = True):
        self.base = Path(base)
        self.settings = settings or Settings()
        self.chain = SimChain(self.base / "chain.json", difficulty=1)
        self.cloud = CloudServer(self.base / "cloud", chain=self.chain)
        self.owner = DataOwner.bootstrap(self.cloud, chain=self.chain,
                                        settings=self.settings,
                                        key_path=self.base / "keys" / "master.json")
        self.cloud.owner_address = self.owner.address

        for name, text in (docs or SAMPLE_DOCS).items():
            self.owner.ingest_text(name, text)
        self.info = self.owner.finalize(
            model_path=self.base / "models" / "cooc.json",
            user_keys_path=self.base / "keys" / "user_keys.json",
            manifest_path=self.base / "keys" / "owner_manifest.json")

        tokenizer = Tokenizer()
        self.user = DataUser(
            keys=self._load_keys(),
            cloud=self.cloud, chain=self.chain, settings=self.settings,
            tokenizer=tokenizer,
            pipeline=ExpansionPipeline.default(
                self.base / "models" / "cooc.json",
                top_k=self.settings.expansion_top_k,
                min_weight=self.settings.expansion_min_weight,
                use_llm=False, vocabulary=tokenizer.lexicon),
        )
        kp = KeyPair()
        self.user.address = kp.address
        self.user.client = ChainClient(self.chain, kp)
        self.user.init_kem(self.base / "keys" / f"kem_{kp.address[:8]}.json")
        if grant:
            self.owner.grant(self.user.address, self.user.kem_pub)

    def _load_keys(self):
        return UserKeyBundle.from_dict(
            json.loads((self.base / "keys" / "user_keys.json").read_text(encoding="utf-8")))

    def new_user(self, name: str = "intruder"):
        """另建一个未授权用户（自有链上密钥）。"""
        tokenizer = Tokenizer()
        user = DataUser(self._load_keys(), self.cloud, chain=self.chain,
                        settings=self.settings, tokenizer=tokenizer,
                        pipeline=ExpansionPipeline.default(
                            self.base / "models" / "cooc.json",
                            top_k=self.settings.expansion_top_k,
                            min_weight=self.settings.expansion_min_weight,
                            use_llm=False, vocabulary=tokenizer.lexicon),
                        name=name)
        kp = KeyPair()
        user.address = kp.address
        user.client = ChainClient(self.chain, kp)
        user.init_kem(self.base / "keys" / f"kem_{kp.address[:8]}.json")
        return user
