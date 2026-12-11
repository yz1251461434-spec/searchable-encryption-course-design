# Web 应用：数据库 + 前后端（本地双服务）

原来的工程是"文件系统当存储"的 CLI 演示：索引在 `runtime/cloud/index.json`、
密文在 `runtime/cloud/blobs/*.bin`。它能证明协议正确，但不能"查、改、增"。
这个 Web 应用把它换成真正的数据库 + HTTP 服务 + 页面，同时**保持零第三方依赖**
（Python 标准库 + SQLite + 原生 JS，无 CDN）。

---

## 一、怎么跑

```bash
python -X utf8 webapp/server.py            # 启动并自动打开浏览器
python -X utf8 webapp/server.py --no-open  # 只启动
python -X utf8 webapp/server.py --reset    # 清库重来（删 runtime/webapp）
```

首次启动会导入 `data/corpus` 的 12 篇语料、建索引、上链，并创建一个默认使用者。
两个端口：

| 端口 | 角色 | 持有 | 不持有 |
| --- | --- | --- | --- |
| 5100 | 云端服务 | 密文、加密索引、胶囊、账本、云端审计 | 明文、任何私钥、明文查询词 |
| 5101 | 客户端服务 | 主密钥、DEK、用户 KEM 私钥、明文源文档 | —（它就是"可信方"） |

`5101` 同时托管页面。浏览器只跟客户端说话；页面上"云端视角"那一屏是直接请求
`5100` 的，用来向老师证明云端手里到底有什么。

单独启动某一侧（调试用）：

```bash
python -X utf8 -m webapp.cloud_api     # 云端
python -X utf8 -m webapp.client_api    # 客户端
```

---

## 二、信任边界怎么落地的

```
浏览器 ──HTTP──▶ 客户端服务(5101) ──HTTP──▶ 云端服务(5100) ──▶ SQLite(cloud.db)
                       │
                       └──▶ SQLite(client.db)：密钥、明文底稿
```

实现手段很朴素但有效：客户端侧的 `HttpCloud` / `HttpChainClient`
（`webapp/http_adapters.py`）实现了与 `CloudServer` / `SimChain` **相同的接口**，
所以 `se/owner.py`、`se/user.py` 里的协议代码一行没改，但它们发出的每个请求
都要跨进程序列化。跨进程这一道墙就是"云不知道关键词"的实际保证。

而云端进程里根本不存在解密所需的材料：

| 检查 | 结果 |
| --- | --- |
| `cloud.db` 里有明文吗 | 无。文档是 `.bin` 密文，索引里只有 HMAC tag |
| 云端进程能解开 capsule 吗 | 不能。胶囊用用户公钥封装，私钥在 `client.db` |
| 云端能看到查询词吗 | 不能。收到的只有 `tags`（16 字节 hex）与 `groups` |
| 云端能伪造结果吗 | 不能。Merkle 根在链上，客户端三重校验会拒 |

`tests/test_webapp_store.py::test_cloud_has_no_plaintext` 与
`webapp/api_smoke.py` 的第 [3][4] 步都在自动检查这几条。

---

## 三、数据模型

### cloud.db（云端，**没有秘密**）

| 表 | 内容 |
| --- | --- |
| `documents` | `doc_id`（HMAC 假名）、密文 `BLOB`、大小、`kem` 标记、时间 |
| `index_entries` | 每个 tag 一行：`epoch / df / list_hash / leaf` |
| `postings` | 倒排明细 `(tag, doc_id, tf)`，供页面点开看命中 |
| `index_docs` | `doc_id → 稠密文档号`，压缩编码用 |
| `capsules` | `(doc_id, user) → 胶囊密文`（公钥封装后的 DEK） |
| `blocks` / `txs` / `accounts` | 账本：区块、交易、nonce |
| `audit` | 云端审计（含被拒绝的检索） |
| `meta` | `index_json`（压缩索引原文）、`index_meta`、`chain`（状态根） |

### client.db（客户端，可信侧）

| 表 | 内容 |
| --- | --- |
| `keys` | 主密钥、钥匙环（DEK）、下发密钥包、各用户签名/KEM 私钥 |
| `documents_plain` | 明文源文档（拥有者自己的底稿） |
| `users` | 使用者地址、KEM 公钥 |
| `grants` | 授权记录（谁、哪些文档、何时、是否已撤销） |
| `audit` | 客户端审计 |

**为什么明文放在客户端库**：数据拥有者本来就有原文，这是它的底稿；加密是为了
防云，不是防自己。云端库里没有任何明文，才是需要证明的那一半。

---

## 四、接口

### 客户端（5101）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/session` | 拥有者地址、epoch/version/root、文档列表、用户、云端统计 |
| POST | `/api/search` | 本地分词+扩展 → 陷门 → 云端 → 验证上链 → 解密 |
| GET | `/api/trapdoor?query=` | 只返回陷门（教学用：看它确实没有明文） |
| GET | `/api/groups?query=` | 扩展分组预览（组内 OR / 组间 AND） |
| POST | `/api/docs` | 新增文档（加密入库，换代重建索引） |
| PUT | `/api/docs/{id}` | 修改（换 DEK + epoch+1） |
| DELETE | `/api/docs/{id}` | 删除（连密文、DEK、胶囊一起移除） |
| POST | `/api/users` | 新建使用者（独立签名密钥 + KEM 密钥） |
| POST | `/api/grant` | 按文档授权（`doc_ids` 省略=全部） |
| POST | `/api/revoke` | 撤销（删胶囊 + 链上撤权） |
| GET | `/api/grants` | 授权记录 + 胶囊统计 |
| GET | `/api/pipeline?flow=search\|ingest` | **过程可视化**：步骤定义 + 每步真实源码（见第九节） |
| GET | `/api/audit` | 客户端审计 |
| GET | `/api/ledger` | 账本（代理到云端） |

### 云端（5100）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 自述：`owns_plaintext=false, owns_private_keys=false` |
| GET | `/api/summary` | 文档数、条目数、postings、胶囊、索引体积、链高 |
| GET/POST | `/api/index` | 取/存索引（存的是压缩形态） |
| POST | `/api/search` | **只接受陷门**，做 epoch 校验与链上授权校验 |
| GET | `/api/doc/{id}` | 取密文（base64） |
| GET | `/api/keyring` | 胶囊（密文形态） |
| GET | `/api/keywords?limit=` | 索引条目样例（tag + df） |
| GET | `/api/entry/{tag}` | 某 tag 的倒排明细 |
| POST | `/api/chain/tx` | 提交签名交易 |
| POST | `/api/chain/call` | 只读合约调用 |
| GET | `/api/chain/ledger` | 区块、交易、链自检 |
| GET | `/api/audit` | 云端审计 |
| POST | `/api/tamper/drop` | 恶意云模拟：悄悄删掉某篇的倒排（会被检出） |

---

## 五、页面上能做什么

| 页 | 操作 | 演示价值 |
| --- | --- | --- |
| 检索 | 输入词 → 看扩展分组、命中文档、被拒文档、三重校验回执 | 一次点击展示完整协议 |
| 检索 → 展开陷门 | 看 `tags/groups/epoch/request_id` | 证明"原词不出本地" |
| 文档 | 新增 / 编辑 / 删除 | 演示加密入库、换代重建、前向安全 |
| 授权 | 新建使用者、按文档授权、撤销 | 演示细粒度授权与"命中但解不开" |
| 云端视角 | 云端库统计、tag 列表、点开看倒排明细 | 证明云端没有明文 |
| 账本 | 区块/交易列表、链完整性自检 | 证明结果验证可审计 |
| 审计 | 云端 / 客户端两份日志 | 演示越权被拒也留痕 |

---

## 六、改了什么、没改什么

**没改**：`se/crypto/*`、`se/index/*`、`se/protocol.py`、`se/chain/zk.py` 与全部协议逻辑。
它们继续由 CLI（`demo.py`）使用，Web 应用跑的是同一套代码。

**小改**：`se/owner.py` 加了两个能力，都是 Web 应用必需的：

1. `keys_dir` 参数：钥匙环不再硬编码写到 `runtime/keys/`，可隔离到 `runtime/webapp/keys/`；
2. `delete_document()`：删除文档时一并清理密文、DEK、胶囊，并 `epoch += 1` 重建索引
   （删除后索引变了，旧代陷门必须失效）。

**新增**：`webapp/` 整个目录（约 1900 行）。

---

## 七、自检与测试

```bash
python -X utf8 webapp/selfcheck.py    # 存储层：索引根可复现 + 云端零明文
python -X utf8 webapp/api_smoke.py    # 接口：检索/新增/修改/授权/撤销/删除/账本
python -X utf8 -m unittest tests.test_webapp_store -v   # 8 项存储层测试
```

`api_smoke.py` 的实际输出（2026-12-11 一轮）摘要：

```
[2] 检索「糖尿病」  命中 5，解密 3，拒 0 — 完整性 passed
[3] 陷门不含明文查询词   tags=9 个，epoch=0
[4] 云端索引不含明文关键词   281290 → 158354 B
[5] 新增一篇文档     12 → 13 — epoch=1 version=2，新文档可被检索到
[6] 修改后内容可被新陷门检索，修改前的内容已检索不到
[7] 只授权 1 篇 → 该用户命中 6、解密 1、被拒 4
[8] 撤销后连检索都被链上拒绝
[9] 删除文档 → 换代至 epoch 3
[10] 链高 14，14 笔交易，链完整
```

---

## 八、已知限制

1. **单机双进程，不是真实部署**。云端与客户端在同一个操作系统上，靠端口与库文件
   隔离，用来证明"协议层不依赖同进程"。真正跨机需要给云端加 HTTPS 与鉴权。
2. **没有登录与多租户**。"当前用户"是页面上的下拉框，切换身份不做口令校验——
   课程演示够用，生产必须补认证。
3. **每次检索都重建上下文**。客户端按 `(文档数, 更新时间, version, epoch)` 缓存
   DataOwner，数据变了才重建；12 篇语料重建约 0.3 s，语料上万时需要增量索引。
4. **索引换代成本 O(词表)**。改一篇文档要重算全部 tag，这是"整体换代"的固有代价，
   Diana/Sophos 的分块方案能降到 O(新增词)，属后续工作。
5. **页面是只读快照发布版**。`webapp/export_static.py` 导出的静态版不含后端，
   写操作会被拦下并提示"演示版只读"。

---

## 九、过程可视化：走到哪一步、跑的是哪段代码

页面上有两块常驻的「执行链路」面板（检索页在右侧，文档页在右侧），它不是示意图，
而是**由后端从仓库里实时抽出来的真实步骤与源码**。

### 9.1 数据从哪来

`webapp/pipeline.py` 声明两条流水线的步骤清单，每步只写一个符号引用：

```python
{"id": "trapdoor", "stage": "客户端", "title": "生成陷门",
 "ref": "se/user.py:DataUser.trapdoor_with_plan", "out": "陷门 JSON"}
```

取源码时不用手抄，走 `inspect`：

```python
obj = _resolve("se/user.py:DataUser.trapdoor_with_plan")   # import 模块 → 取类 → 取方法
lines, start = inspect.getsourcelines(obj)                  # 真实行号
text = textwrap.dedent("".join(lines))
```

所以**改了 `se/` 下的实现，页面上的代码会跟着变**，不存在"文档和代码对不上"。
这也是答辩时最容易被追问的点：屏幕上那几十行确实是系统正在跑的代码。

### 9.2 检索链路（11 步，4 个阶段）

| 阶段 | 步骤 | 真实实现 |
| --- | --- | --- |
| 客户端 | 本地分词 | `se/index/tokenizer.py:Tokenizer.tokenize` |
| 客户端 | AI 关键词扩展 | `se/expansion/pipeline.py:ExpansionPipeline.expand` |
| 客户端 | 生成陷门 | `se/user.py:DataUser.trapdoor_with_plan` |
| 客户端 | HMAC 派生 tag | `se/index/inverted_index.py:keyword_tag` |
| 云端 | 云端匹配 | `se/cloud.py:CloudServer.search` |
| 云端 | 打包应答与证明 | `se/index/inverted_index.py:EncryptedInvertedIndex.proof_bundle` |
| 验证 | 条目摘要自洽 | `se/protocol.py:verify_entries` |
| 验证 | 链下完整性重算 | `se/protocol.py:recompute_hits` |
| 验证 | 链上回执 | `se/chain/contract.py:SearchIndexVerifier._verifyResult` |
| 解密 | KEM 开封 | `se/crypto/kem.py:decapsulate` |
| 解密 | 解密正文 | `se/crypto/primitives.py:unseal` |

入库链路 7 步：分词与词频 → 生成每文档 DEK → 加密正文 → 文件名假名化 → 上传密文
→ 写入加密倒排索引 → 索引承诺上链。

### 9.3 时间是怎么标的

**只有阶段级耗时是真的**（来自 `DataUser.search` 里 `t4 - t0` 的分段计时），界面把它
标在阶段标题右侧：`客户端 2.0 ms / 云端 19.4 ms / 验证 102 ms / 解密 396 ms`。
阶段内各步骤共用这段时间，所以步骤行只显示状态，不编造单步毫秒数——这一点在报告里
要写清楚，别让老师以为每步都独立计时。

动画是按真实阶段耗时等比放慢重放的（约 1.5 s 走完），用来让观众看清顺序，不改变数据。

### 9.4 代码面板的两个细节

- 语法高亮是手写的 Python 扫描器（`tokenizePython`），先产出 token 再按行重排，
  所以跨行三引号字符串也能正确分行；不引 Prism/Highlight.js，保持零外部依赖、离线可用。
- 代码是深色块（GitHub Dark 配色），行号与源码行号一致（`step.line` 起），
  顶部显示 `文件:行号 · 行数`，右上角可一键复制。

### 9.5 演示时怎么用

```bash
python -X utf8 webapp/server.py              # 打开 http://127.0.0.1:5101/
# 也可直接带参数进入某个状态：
#   /?q=糖尿病                 自动检索并播放链路
#   /?q=糖尿病&step=recompute  直接打开"链下完整性重算"的源码
#   /?view=cloud               直接落到云端视角
```

在页面上点任一步骤 → 右侧切到「代码」页签，显示该步真实实现；点「链路」页签回到流程。
