# AI 辅助关键词扩展的可搜索加密系统（含区块链结果验证）

课程设计题目三的完整实现：**数据拥有者 / 数据使用者 / 云服务器**三实体可搜索加密系统，
关键词扩展采用"领域同义词 + 语料共现语义 + 可选 LLM"三源融合，结果返回前由**智能合约**
基于链上索引承诺做 Merkle 证明校验与完整性重算。

- 纯 Python 标准库实现，**零第三方依赖**（`clone` 下来即可运行）
- 53 个单元/集成测试，覆盖密码学向量、索引语义、篡改检测、链上审计
- 配套 Solidity 合约 `contracts/SearchIndexVerifier.sol` 作为上链部署参考

> **仓库**：<https://github.com/yz1251461434-spec/searchable-encryption-course-design>
> **保存即同步**：`python sync.py`（说明见 [docs/实时同步与协作.md](docs/实时同步与协作.md)）

---

## 一、快速开始

```bash
python demo.py                     # 端到端演示（推荐答辩时跑这个）
python demo.py --tamper            # 追加恶意云三类篡改检测
python demo.py --query "视网膜病变 治疗" --mode AND
python demo.py --no-expansion      # 关闭 AI 扩展做对照
python -m unittest discover -s tests -t .    # 53 个测试
python -X utf8 experiments/bench.py          # 生成 docs/实验数据.md
python sync.py                               # 自动同步：保存即提交并推送
```

> Windows 控制台如出现中文乱码，在命令前加 `-X utf8`，或 `set PYTHONUTF8=1`。

演示会依次打印：实体初始化 → 加密入库 → 索引上链 → 本地关键词扩展 → 陷门生成 →
云端检索与证明 → 三重验证 + 链上回执 → 解密结果 → 篡改检测 → 账本完整性。

---

## 二、目录结构

```
ai-se-blockchain/
├── se/                        核心包
│   ├── crypto/                密码学原语
│   │   ├── aes.py             纯 Python AES-128/192/256（FIPS-197 向量校验通过）
│   │   ├── primitives.py      AES-CTR + HMAC-SHA256 Encrypt-then-MAC、HKDF-SHA256
│   │   ├── merkle.py          Merkle 树、证明生成与校验（0x00/0x01 域分离）
│   │   └── ecdsa.py           secp256k1 ECDSA（RFC6979 派生 k、低 s 归一化）
│   ├── index/
│   │   ├── tokenizer.py       自定义分词：最大正向匹配 + 嵌套词 + 二元组回退 + 停用词
│   │   └── inverted_index.py  加密倒排索引、HMAC 陷门、Merkle 证明打包
│   ├── expansion/             AI 关键词扩展
│   │   ├── dictionary.py      领域同义词（人工确认，权重 0.9）
│   │   ├── embedding.py       语料共现向量 + 余弦相似度（分布语义）
│   │   ├── llm.py             可选 LLM 扩展（OpenAI 兼容接口，默认关闭）
│   │   └── pipeline.py        多源融合（max 加权 + 阈值 + Top-K + 来源溯源）
│   ├── chain/
│   │   ├── sim_chain.py       模拟链：签名交易、nonce 防重放、PoW 出块、状态根
│   │   └── contract.py        SearchIndexVerifier 合约逻辑（Python 版）
│   ├── owner.py               数据拥有者
│   ├── user.py                数据使用者（扩展 + 陷门 + 验证 + 解密）
│   ├── cloud.py               云服务器（存储 + 匹配 + 应答包 + 恶意行为模拟）
│   ├── protocol.py            三方共用的验证协议规范（条目校验 / 完整性重算 / 摘要）
│   └── keys.py                主密钥与功能密钥派生
├── contracts/SearchIndexVerifier.sol   智能合约（keccak256 版，部署参考）
├── data/                      领域词典、同义词表、12 篇中英混排语料
├── demo.py                    端到端演示
├── experiments/bench.py       四组实验，输出 docs/实验数据.md
├── tests/                     53 个测试
├── docs/分工与模块设计.md      三人分工、模块契约、Git 流程、里程碑
└── runtime/                   运行产物（密钥、密文、链数据；已 gitignore）
```

---

## 三、系统架构与流程

```
        ① 密文 + 加密索引                ② 索引 Merkle 根、授权
┌──────────────┐  ──────────────────▶  ┌──────────────┐  ──────────▶  ┌──────────────────┐
│ 数据拥有者 DO │                       │ 云服务器 CS   │               │ 区块链 / 智能合约 │
│ 主密钥 MSK    │                       │ 只见 HMAC tag │               │ 索引承诺 + 审计   │
└──────────────┘                       │ 与密文        │               └──────────────────┘
        │ ③ 安全信道：K_idx/K_file、扩展模型  │  ▲ ④ 陷门（只有 tag）        ▲ ⑤ 验证交易
        ▼                                  ▼  │                            │
┌──────────────┐  ④ 加密关键词（陷门）  ┌──────────────┐  ⑥ 密文 + 证明   │
│ 数据使用者 DU │  ───────────────────▶ │ 云端匹配      │  ────────────────┘
│ AI 扩展 + 验证│  ◀─────────────────── │ 返回结果+证明 │
└──────────────┘  ⑥ 应答包               └──────────────┘
```

**协议五步**

1. **Setup**：DO 生成 MSK，经 HKDF 派生 `K_file / K_mac / K_idx / K_docid / K_chain`。
2. **Index & Upload**：逐文件 `docId = HMAC(K_docid, 文件名)`，正文用
   `AES-256-CTR` + `HMAC-SHA256`（Encrypt-then-MAC，AAD 绑定 docId）封装；
   每个关键词 `tag = HMAC(K_idx, "kw:"+词)[:16]` 构成倒排表；所有条目摘要建 Merkle 树，
   **根上链**（`commitIndex`）。
3. **Trapdoor**：DU 本地分词 → AI 扩展（组内 OR）→ 每个候选词算 tag，得到"陷门组"，
   只把 tag 发给云；原始查询词不出本地。
4. **Search**：云用 tag 在加密倒排表上做"组内并集、组间 AND/OR"，返回命中 docId、
   密文，以及**每条关键词条目的倒排列表 + Merkle 路径**。
5. **Verify & Decrypt**：DU 做三重校验（根一致性 / 条目摘要与路径 / 完整性重算），
   通过后提交 `verifyResult` 交易，合约复核并落审计事件 `SearchVerified`；最后用
   `file_key = HKDF(K_file, docId)` 解密命中密文。

**能防什么**

| 威胁 | 防护 |
| --- | --- |
| 云偷看文档内容 | AES-256-CTR 密文存储，密钥不出客户端 |
| 云反推关键词 | tag 是 HMAC(K_idx, ·)，无密钥无法离线猜测 |
| 云反推文件名 | docId 为 HMAC 假名，文件名加密在密文头部 |
| 云伪造/篡改倒排条目 | 条目摘要 + Merkle 路径必须归约到链上根 |
| 云漏返回 / 多返回结果 | 用返回的倒排列表独立重算命中集合并与声称结果比对 |
| 云用过期索引应答 | 应答根必须等于链上最新承诺 |
| 未授权用户检索 | 云检索前查链上 `hasAccess`，授权由 DO 的链上交易控制 |
| 交易伪造 / 重放 | ECDSA 签名 + nonce 单调 + requestId 唯一 |
| 事后抵赖 | 每次验证都有链上事件与回执，可审计 |

---

## 四、关键设计说明（答辩可直接讲）

**1. 为什么要"嵌套词索引"**
中文长词常包含短词（"2型糖尿病" ⊃ "糖尿病"）。若只索引最长匹配，搜"糖尿病"会漏掉
只写"2型糖尿病"的病历。分词器在命中长词时同时产出词典内的嵌套短词，解决漏召回。

**2. 为什么扩展要"组内 OR、组间 AND"**
若把原词与扩展词拉平后统一 AND，同义词之间互相排斥，结果必然为空。正确语义是：
每个原始词与其扩展词构成一组做并集（提升召回），组间按用户指定的 AND/OR 组合。

**3. 为什么不能只验 Merkle 路径**
Merkle 路径只能证明"返回的条目属于索引"，不能证明"没有少返回条目"。因此应答包
必须附带倒排列表，客户端/合约重算命中集合与声称结果比对，才能发现**不完备结果**攻击。
代价是返回数据量变大，`--verify-mode digest` 展示了"只验摘要"的取舍：省带宽但失去
完整性保证（合约会明确拒绝这种应答）。

**4. 链上验证的成本取舍**
真实以太坊逐条重算倒排列表 gas 极高。本工程在模拟链上直接重算以保证逻辑等价，
生产可改为乐观挑战（先接受，争议时罚没质押）或 zk 证明。报告"局限"一节如实讨论。

**5. AI 扩展的隐私边界**
扩展在客户端完成，云端只见 tag；但若启用第三方 LLM，查询词会发给模型提供方，
与"密文检索不泄关键词"冲突。因此 LLM 扩展默认关闭，推荐本地部署模型，或只对
公共词表做概念扩展。

**6. 泄漏面（诚实披露）**
确定性 tag 会暴露"两次查询是否同一关键词"（search pattern）与"哪些文档命中"
（access pattern），并可能遭受频率分析。可用的缓解：查询填充、结果填充、受限
泄露的 ORAM/前向安全 SSE。本工程通过 HMAC 掩盖明文、通过链上验证保证结果正确性，
但不隐藏访问模式——这属于 SSE 的固有权衡，报告中会写明。

---

## 五、实验数据（摘录，完整见 `docs/实验数据.md`）

| 文档数 | 关键词条目 | 构建耗时 | 索引大小 | 密文膨胀 |
| --- | --- | --- | --- | --- |
| 4 | 273 | 260 ms | 89 KB | 25.5% |
| 12 | 837 | 431 ms | 275 KB | 26.1% |

单次查询（12 文档，5 次均值）：陷门 0.6 ms / 云端检索+证明 13.6 ms / 验证+上链 96 ms /
解密 95 ms。耗时大头是纯 Python AES 与 ECDSA 标量乘，换 AES-NI 或原生库可降 1~2 个数量级。

扩展效果（真值 = 明文含查询词）：关闭时 P=1.00 R=1.00；开启时 P=0.82 R=1.00（F1 0.90）——
扩展以少量准确率换取语义召回，符合"AI 辅助扩展"的设计目标。

安全实验：截断结果、删改倒排条目、伪造索引根、未授权检索四类攻击各 5 次，检出率 100%。

---

## 六、三人分工

见 `docs/分工与模块设计.md`，含模块边界、接口契约、Git 分支规范、里程碑与验收清单。
一句话版本：

| 成员 | 负责模块 | 核心文件 |
| --- | --- | --- |
| A（组长）密码学与索引 | 加密算法、密钥派生、分词、倒排索引、Merkle | `se/crypto/*`、`se/keys.py`、`se/index/*` |
| B 云服务与检索 | 存储、匹配、应答包、CLI/演示、性能实验 | `se/cloud.py`、`demo.py`、`experiments/bench.py` |
| C 关键词扩展与区块链 | 扩展器与融合、模拟链、合约、验证协议 | `se/expansion/*`、`se/chain/*`、`contracts/*` |

---

## 七、与报告章节的对应

| 报告章节 | 可引用材料 |
| --- | --- |
| 绪论 / 相关工作 | 本 README 第三节、`docs/分工与模块设计.md` 的协议描述 |
| 系统设计 | 架构图、模块契约、数据格式（陷门/应答包/验证载荷） |
| 系统实现 | 各模块 docstring（含设计取舍说明）、AES/ECDSA/Merkle 实现 |
| 实验与分析 | `docs/实验数据.md` 四组表格 + `demo.py --tamper` 输出 |
| 安全性分析 | 第三节威胁表 + 第四节第 6 条泄漏面 |
| 总结与展望 | 第四节第 4/5 条的局限与扩展方向 |

## 八、仓库与自动同步

仓库：<https://github.com/yz1251461434-spec/searchable-encryption-course-design>（public）

git 本身没有实时同步，日常开发用 `sync.py` 补上这一层：

```bash
git clone https://github.com/yz1251461434-spec/searchable-encryption-course-design.git
cd searchable-encryption-course-design
git config user.name "你的名字"      # 首次，commit 才显示对的人
python sync.py                       # 保存文件 → 3 秒后自动提交并推送
```

- 变更检测走 `git status --porcelain -z`，天然遵守 `.gitignore`，`runtime/`（密钥/密文/链数据）不会被推上去
- 去抖 3 秒，躲开编辑器"先清空再写入"的中间态
- 推送失败本地提交保留，指数退避重试；rebase 冲突立刻 `--abort`，不留冲突标记
- 默认每 60 秒拉一次队友提交（`--no-pull` 可关）

完整说明、冲突处理 SOP、开机自启配置见 **[docs/实时同步与协作.md](docs/实时同步与协作.md)**。

## 九、后续可扩展方向

- 每文档密钥封装（KEM）实现细粒度授权，替代共享 K_file 模式
- 前向安全 SSE（如 Sophos/Diana）抵抗文件更新后的历史陷门重放
- 用 zk-SNARK 把"完整性重算"移到链下证明、链上常数验证
- 中文分词换用 jieba/领域词典自动挖掘（`build_lexicon_from_corpus` 已提供候选词挖掘）
- 索引压缩（差分编码 + Elias-Fano）降低大规模语料下的索引体积
