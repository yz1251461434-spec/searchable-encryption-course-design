# AI 辅助关键词扩展的可搜索加密系统（含区块链结果验证）

课程设计题目三的完整实现：**数据拥有者 / 数据使用者 / 云服务器**三实体可搜索加密系统，
关键词扩展采用"领域同义词 + 语料共现语义 + 可选 LLM"三源融合，结果返回前由**智能合约**
基于链上索引承诺做 Merkle 证明校验与完整性重算。

- 纯 Python 标准库实现，**核心库与 Web 服务零第三方依赖**（`clone` 下来即可运行）；
  只有可选的桌面外壳 `webapp/desktop.py` 用到 `pywebview`（见 `requirements-desktop.txt`），
  不装它不影响任何协议、测试与 `webapp/server.py`
- 122 个单元/集成测试，覆盖密码学向量、索引语义、篡改检测、链上审计、五个扩展方向
- 配套 Solidity 合约 `contracts/SearchIndexVerifier.sol` 作为上链部署参考（含 O(1) 证明路径）
- 五个进阶扩展全部落地：每文档 KEM 细粒度授权、前向安全 SSE、链下证明 + 链上常数验证、
  领域词典自动挖掘、索引压缩，详见 [docs/扩展设计.md](docs/扩展设计.md)

> **仓库**：<https://github.com/yz1251461434-spec/searchable-encryption-course-design>
> **保存即同步**：`python sync.py`（说明见 [docs/实时同步与协作.md](docs/实时同步与协作.md)）
> **接手/交接**：见 [交接说明.md](交接说明.md) —— 当前进度、代码地图、已踩的坑、待办优先级

---

## 一、快速开始

```bash
python demo.py                     # 端到端演示（10 段，含五个扩展）
python demo.py --no-ext            # 只看原始设计（跳过扩展演示）
python demo.py --tamper            # 追加恶意云三类篡改检测
python demo.py --query "视网膜病变 治疗" --mode AND
python demo.py --no-expansion      # 关闭 AI 扩展做对照
python -m unittest discover -s tests -t .    # 122 个测试
python -X utf8 experiments/bench.py          # 生成 docs/实验数据.md（E1~E7）
python -X utf8 -m se.index.lexicon_mining --merge   # 语料挖掘新词并并入词典
python sync.py                               # 自动同步：保存即提交并推送
python -X utf8 webapp/server.py              # 启动 Web 应用（数据库 + 前后端）
python -X utf8 webapp/desktop.py             # 桌面程序：原生窗口，不起浏览器
python -X utf8 tools/make_shortcut.py        # 在桌面生成「可搜索加密系统」图标
python -X utf8 webapp/backup.py              # 立即备份数据（也可 backup.bat）
python -X utf8 webapp/backup.py --list       # 查看已有快照
python -X utf8 webapp/backup.py --restore X  # 从快照还原（先停服务）
```

> **Windows 桌面程序（推荐）**：跑一次 `tools/make_shortcut.py`，桌面上就有
> 「可搜索加密系统」图标。双击即开 —— 原生窗口，不出现浏览器、不用记端口，
> 关掉窗口服务自动停。图标是 `tools/gen_icon.py` 用标准库画的（紫底白锁，7 档尺寸）。
>
> 也可以双击 **`start.bat`** 走浏览器版，双击 **`backup.bat`** 备份，
> **`autostart.bat`** 装开机自启、**`autostart.bat off`** 取消。

> Windows 控制台如出现中文乱码，在命令前加 `-X utf8`，或 `set PYTHONUTF8=1`。

演示会依次打印：实体初始化 → 加密入库 → 索引上链 → 本地关键词扩展 → 陷门生成 →
云端检索与证明 → 三重验证 + 链上回执 → 解密结果 → 篡改检测 → 账本完整性 →
**KEM 细粒度授权 → 两条链上验证路径对比 → 前向安全换代 → 索引压缩与词典挖掘**。

---

## 二、目录结构

```
ai-se-blockchain/
├── se/                        核心包
│   ├── crypto/                密码学原语
│   │   ├── aes.py             纯 Python AES-128/192/256（FIPS-197 向量校验通过）
│   │   ├── primitives.py      AES-CTR + HMAC-SHA256 Encrypt-then-MAC、HKDF-SHA256
│   │   ├── merkle.py          Merkle 树、证明生成与校验（0x00/0x01 域分离）
│   │   ├── ecdsa.py           secp256k1 ECDSA（RFC6979 派生 k、低 s 归一化）
│   │   └── kem.py             ECIES 密钥封装（ECDH + HKDF + AES-CTR/HMAC）      ★扩展
│   ├── index/
│   │   ├── tokenizer.py       自定义分词：最大正向匹配 + 嵌套词 + 二元组回退 + 停用词
│   │   ├── inverted_index.py  加密倒排索引、HMAC 陷门（按 epoch 派生）、Merkle 证明打包
│   │   ├── compression.py     倒排层压缩：差分 + varint / Elias-Fano 择优          ★扩展
│   │   └── lexicon_mining.py  无监督新词发现：频次 + 互信息 + 左右熵              ★扩展
│   ├── expansion/             AI 关键词扩展
│   │   ├── dictionary.py      领域同义词（人工确认，权重 0.9）
│   │   ├── embedding.py       语料共现向量 + 余弦相似度（分布语义）
│   │   ├── llm.py             可选 LLM 扩展（OpenAI 兼容接口，默认关闭）
│   │   └── pipeline.py        多源融合（max 加权 + 阈值 + Top-K + 来源溯源）
│   ├── chain/
│   │   ├── sim_chain.py       模拟链：签名交易、nonce 防重放、PoW 出块、状态根
│   │   ├── contract.py        SearchIndexVerifier 合约逻辑（Python 版，含挑战窗口）
│   │   └── zk.py              Pedersen 承诺 + Fiat-Shamir 打开证明（O(1) 上链）    ★扩展
│   ├── kem.py                 每文档 DEK 的钥匙环：封装/解封/撤销/换密钥          ★扩展
│   ├── owner.py               数据拥有者（含 epoch 演进与按范围授权）
│   ├── user.py                数据使用者（扩展 + 陷门 + 验证 + 解密 + 拒解记录）
│   ├── cloud.py               云服务器（存储 + 匹配 + 应答包 + 恶意行为模拟）
│   ├── protocol.py            三方共用的验证协议规范（条目校验 / 完整性重算 / 摘要）
│   └── keys.py                主密钥与功能密钥派生
├── contracts/SearchIndexVerifier.sol   智能合约（keccak256 + 0x06/0x07 预编译）
├── data/                      领域词典、自动挖掘词典、同义词表、12 篇中英混排语料
├── demo.py                    端到端演示（10 段）
├── experiments/bench.py       七组实验（E1~E7），输出 docs/实验数据.md
├── webapp/                    Web 应用：SQLite + 双服务 + 前端页面（含过程可视化）
│   ├── desktop.py             桌面程序外壳（原生窗口承载同一页面，可选，需 pywebview）
│   └── backup.py              在线快照 / 还原（SQLite backup API，含 keys/）
├── assets/app.ico              程序图标（tools/gen_icon.py 用标准库画出，7 档尺寸）
├── tools/gen_icon.py           生成图标（无 Pillow 依赖）
├── tools/make_shortcut.py      在桌面生成程序快捷方式（ctypes 调 IShellLink）
│   ├── backup.py              数据快照与还原（SQLite 在线 backup API）
│   └── db.py / db_store.py    双库 schema 与"只重写落盘"的云端/链适配
├── start.bat / backup.bat     双击启服务 / 备份（Windows）
├── autostart.bat              开机自启开关（写用户启动文件夹，无需管理员）
├── cloudflare/                未启用的可选分支：Worker + D1 + 浏览器端密码学（27 项对拍）
├── tests/                     122 个测试
├── docs/分工与模块设计.md      三人分工、模块契约、Git 流程、里程碑
├── docs/扩展设计.md            五个扩展的机制、数据、取舍与诚实局限
├── docs/开发日志.md            过程记录：时间线、关键决策、问题与对策、可复现命令
├── docs/Web应用.md             数据库模型、接口清单、信任边界、过程可视化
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
| 已授权用户越权读别的文档 | 每文档独立 DEK，只对授权范围做 KEM 封装；缺胶囊即 `PermissionError` |
| 历史陷门重放读取新文档 | 索引密钥按 epoch 演进，云端拒绝跨代陷门 |
| 云提交伪造的验证结果 | Pedersen 承诺 + Fiat-Shamir 打开证明，链上 3 次标量乘校验 |
| 承诺正确但结果算错 | 20 块挑战窗口内可提交完整倒排列表，合约重算判罚 |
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

**4. 链上验证的成本取舍（已落地优化）**
真实以太坊逐条重算倒排列表 gas 极高。本工程保留 `--onchain-mode full` 的 O(n) 重算作为
"审计路径"，同时实现了 `proof` 路径：链下算好结果，只提交 Pedersen 承诺 + Fiat-Shamir
打开证明，链上 **3 次标量乘**即可验证（`se/chain/zk.py`，合约走 0x06/0x07 预编译）。
诚实说明：这只是"承诺正确性"，不是"计算正确性"——所以配套 `challengeResult` 做乐观验证，
窗口内任何人可提交完整倒排列表让合约重算判罚。与真 zk-SNARK 的差距（可信设置、pairing）
在 `docs/扩展设计.md` 第三节与合约文末注释里如实写明。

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

## 五、实验数据（摘录，完整见 `docs/实验数据.md`，共 E1~E7 七组）

**索引规模**（E1）

| 文档数 | 关键词条目 | 构建耗时 | 索引落盘 | 索引未压缩 | 密文膨胀 |
| --- | --- | --- | --- | --- | --- |
| 4 | 273 | 330 ms | 50.7 KB | 89.3 KB | 28.3% |
| 12 | 837 | 510 ms | 154.6 KB | 274.7 KB | 29.0% |

**单次查询**（E2，12 文档 18 次均值）：陷门 0.6 ms / 云端检索+证明 15.3 ms / 验证+上链 107 ms /
解密 311 ms / 合计 434 ms（p95 614 ms）。耗时大头是纯 Python AES 与 secp256k1 标量乘——
KEM 每篇解密要多做一次 ECDH，Python 里一次标量乘约 80 ms，换 libsecp256k1 可降 3 个数量级。

**扩展效果**（E3，真值 = 明文含查询词）：关闭时 P=1.00 R=1.00；开启时 P=0.82 R=1.00（F1 0.90）——
以少量准确率换语义召回，符合"AI 辅助扩展"的设计目标。

**安全实验**（E4）：截断结果、删改倒排条目、伪造索引根、未授权检索四类攻击各 5 次，检出率 100%。

**索引压缩**（E5）：落盘体积降 **43.2% ~ 43.7%**；倒排层从 20 B/条压到 **29.65 bit ≈ 3.7 B/条**。

**KEM 细粒度授权**（E6）：

| 授权范围 | 已封装 | 检索命中 | 成功解密 | 缺胶囊被拒 | 拒绝率 |
| --- | --- | --- | --- | --- | --- |
| 全部 12 篇 | 12 | 22 | 22 | 0 | 0.0% |
| 半数 6 篇 | 6 | 22 | 12 | 10 | 45.5% |
| 单篇 | 1 | 22 | 3 | 19 | 86.4% |

检索能力不受影响（仍命中 22 次），但可解密范围严格受封装范围约束——这就是"可检索不可读"。

**链上验证成本**（E7）：

| 模式 | 客户端验证 | 上链负载 | 链上工作量 |
| --- | --- | --- | --- |
| 链上全量重算 | 99.7 ms | 8.1 KB | O(n)：逐条重算列表摘要 |
| 链下证明 + 常数验证 | 335.5 ms | 0.6 KB | O(1)：3 次标量乘 |

上链负载降 13 倍、链上工作量与规模解耦；客户端变慢是纯 Python 标量乘的锅，
链上用 0x06/0x07 预编译后恒定约 20k gas，规模越大优势越明显。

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
| 绪论 / 相关工作 | 本 README 第三节、`docs/分工与模块设计.md` 的协议描述、`docs/扩展设计.md` 各节引言 |
| 系统设计 | 架构图、模块契约、数据格式（陷门/应答包/验证载荷/胶囊/证明包） |
| 系统实现 | 各模块 docstring（含设计取舍说明）、AES/ECDSA/Merkle/KEM/Elias-Fano 实现 |
| 实验与分析 | `docs/实验数据.md` 七组表格 + `demo.py --tamper` 输出 |
| 优化与对比 | `docs/扩展设计.md` 第六节"与原始设计的对比"表 |
| 系统演示 / 工程实现 | `docs/Web应用.md`（数据库模型、接口、信任边界证据） |
| 安全性分析 | 第三节威胁表 + 第四节第 6 条泄漏面 + 扩展设计各节的"诚实局限" |
| 总结与展望 | 第九节"仍待推进"+ 扩展设计第八节 |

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

## 九、进阶扩展（已全部实现）

原"后续可扩展方向"五条已全部落地，机制、数据、取舍与**诚实局限**见
**[docs/扩展设计.md](docs/扩展设计.md)**：

| 扩展 | 一句话说明 | 开关 |
| --- | --- | --- |
| 每文档 KEM | 每文档独立 DEK，只对授权范围封装，替代共享 `K_file` | `kem_enabled` |
| 前向安全 SSE | `K_{t+1}=HKDF(K_t)`，云端拒绝跨代陷门重放 | `forward_secure` |
| 链下证明 + 常数验证 | Pedersen 承诺 + Fiat-Shamir，链上 3 次标量乘，配挑战窗口 | `onchain_mode` |
| 词典自动挖掘 | 频次 + 互信息 + 左右熵，`--merge` 直接并入分词词典 | `Tokenizer(extra_files=…)` |
| 索引压缩 | 差分 + varint/Elias-Fano 逐条择优，落盘降 43% | `index_compress` |

### 仍待推进（报告"展望"可用）

- zk-SNARK 版验证（circom + pairing），彻底去掉挑战窗口——零依赖约束下无法本地实现
- 分块前向安全（Diana/Sophos），把更新成本从 O(词表) 降到 O(新增词)
- ORAM / 访问模式隐藏，弥补 SSE 固有泄露
- ABE 抗合谋，防止用户之间交换 capsule
- 换原生库（AES-NI、libsecp256k1、Roaring Bitmap）作"生产部署分支"，预期提速 1~2 个数量级

---

## 十、Web 应用（数据库 + 前后端）

CLI 版把"存储"放在文件系统里，够证明协议，但不能查改增。`webapp/` 把它换成
**SQLite + HTTP 双服务 + 页面**，仍然零第三方依赖：

```bash
python -X utf8 webapp/server.py     # 自动打开 http://127.0.0.1:5101/
python -X utf8 webapp/desktop.py    # 桌面程序：同样的服务，装进一个原生窗口
```

`desktop.py` 用 pywebview + 系统自带的 WebView2 承载同一个页面，**服务进程一个没少**
（照样是 5100 云端 + 5101 客户端两个进程）。界面从浏览器搬进程序窗口，只改外壳不改协议：

- 双击桌面图标 → 启动页 → 服务就绪后自动切入应用，全程不出现地址栏
- 关掉窗口 = 服务一起停，端口释放，不留后台进程
- 启动失败不会"双击没反应"：窗口里直接显示错误原因，完整堆栈写进 `runtime/desktop.log`
- 已经有一个实例在跑时，再双击不会抢端口，直接接管窗口

| 端口 | 角色 | 持有什么 |
| --- | --- | --- |
| 5100 | 云端服务 | 密文、加密索引、胶囊、账本、审计 —— **没有明文、没有私钥** |
| 5101 | 客户端服务 | 主密钥、DEK、用户私钥、明文底稿，并托管页面 |

信任边界不是靠注释声明的，而是**两个进程**：客户端侧的 `HttpCloud` / `HttpChainClient`
与 `CloudServer` / `SimChain` 接口一致，所以 `se/` 的协议代码一行没改，
但每个调用都跨进程序列化。把 `runtime/webapp/cloud.db` 单独拷给别人，
里面只有一个 tag 与 `.bin` 密文。

页面包含：检索（含扩展分组、被拒文档、三重校验回执）、文档新增/编辑/删除、
按文档授权与撤销、云端视角（tag 列表 + 倒排明细）、账本与双份审计。

**过程可视化**：检索页与文档页右侧常驻「执行链路」面板，11 步（入库 7 步）逐节点亮，
阶段耗时直接取自 `DataUser.search` 的分段计时；点任一步骤就显示**该步正在运行的真实源码**
（`webapp/pipeline.py` 用 `inspect` 从 `se/` 抽取，带文件行号、可复制）。
改了实现，页面上的代码跟着变，不存在"文档与代码脱节"。

细节、数据模型与接口清单见 **[docs/Web应用.md](docs/Web应用.md)**。

### 数据存在哪、会不会丢

这是两个**落盘的 SQLite 文件**，不是内存数据库：

| 文件 | 表 | 装什么 |
| --- | --- | --- |
| `runtime/webapp/cloud.db` | 10 张 | 密文文档、加密索引、倒排、胶囊、区块/交易、审计 —— **没有明文，没有私钥** |
| `runtime/webapp/client.db` | 6 张 | 明文底稿、主密钥与子密钥、用户公钥、授权记录 |

关掉服务、重启电脑、甚至把整个 `runtime/` 目录删掉重来，都不影响"数据本身"——
只要这两个文件还在，重新执行 `start.bat` 就是原样接上。启动时控制台会打印它们的
路径与大小，页面「数据库」页则列出**每一张表的行数与列名**。

`webapp/backup.py` 用 SQLite 的在线 backup API（不是 `cp` 文件，避免 WAL 里的
事务漏备）打包成 `backups/se-data-时间戳.zip`，内含两个库与 `keys/`。
启动时若距上次快照超过 24 小时会自动再做一份，最多留 12 份。
实测：删掉整个 `runtime/webapp` 再从快照还原，两库 16 张表的行数与删除前逐表一致。

> ⚠ 快照里有主密钥与 KEM 私钥，等同于整套钥匙。别提交进 git、别发公开链接。

### 一个未启用的可选分支：`cloudflare/`

另外还验证过一条"把云端搬到 Cloudflare Workers + D1、加解密放在浏览器"的路线：
`cloudflare/` 里是 Worker 源码、D1 schema，以及把 secp256k1 / HKDF / AES-CTR /
Merkle 移植到 JS 的实现，并配了 **27 项字节级对拍**（`cloudflare/test/parity.mjs`），
证明 JS 版与 Python 版算出的 tag、胶囊、密文逐字节相同（Python 封的胶囊 JS 能解，
JS 封的 Python 也能解）。该分支**未部署、接入 UI**，保留作为"跨端一致性"的工程证据；
当前主线仍是本地双库方案。

---
