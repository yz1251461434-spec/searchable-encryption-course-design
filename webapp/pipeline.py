"""检索 / 入库流水线的「步骤定义 + 真实源码抽取」。

页面要做「过程可视化 + 代码联动」，代码不能是手抄的示例，必须与仓库里正在跑的
源码一致。所以这里不复制任何片段，而是在运行时用 inspect 从模块对象上取：

    module, lineno = resolve("se.index.tokenizer:Tokenizer.tokenize")
    source, start = inspect.getsourcelines(module)

好处是：改了 se/ 下的实现，页面上显示的代码会跟着变，永远不脱节。
"""

from __future__ import annotations

import importlib
import inspect
import textwrap
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

# 每个步骤：id / 阶段 / 标题 / 一句话说明 / 代码定位 / 这一步的「产物」
SEARCH_STEPS: list[dict[str, Any]] = [
    {
        "id": "tokenize",
        "stage": "客户端",
        "title": "本地分词",
        "sub": "把查询串切成词条，跑在数据使用者自己的机器上",
        "ref": "se/index/tokenizer.py:Tokenizer.tokenize",
        "out": "词条列表",
    },
    {
        "id": "expand",
        "stage": "客户端",
        "title": "AI 关键词扩展",
        "sub": "同义词 + 语料共现向量融合，扩展只发生在客户端",
        "ref": "se/expansion/pipeline.py:ExpansionPipeline.expand",
        "out": "分组候选词",
    },
    {
        "id": "trapdoor",
        "stage": "客户端",
        "title": "生成陷门",
        "sub": "按预算筛选候选词，再计算 HMAC 标签并按原词分组",
        "ref": "se/user.py:DataUser._prepare",
        "out": "陷门 JSON",
    },
    {
        "id": "tag",
        "stage": "客户端",
        "title": "HMAC 派生 tag",
        "sub": "K_t 由前向安全派生，云端只见到 16 字节 tag",
        "ref": "se/index/inverted_index.py:keyword_tag",
        "out": "tag 十六进制串",
    },
    {
        "id": "match",
        "stage": "云端",
        "title": "云端匹配",
        "sub": "用 tag 查倒排表，云端全程不知道原词",
        "ref": "se/cloud.py:CloudServer.search",
        "out": "命中文档分片",
    },
    {
        "id": "bundle",
        "stage": "云端",
        "title": "打包应答与证明",
        "sub": "命中条目附带 Merkle 路径与列表哈希，供客户端重算",
        "ref": "se/index/inverted_index.py:EncryptedInvertedIndex.proof_bundle",
        "out": "应答包 bundle",
    },
    {
        "id": "entries",
        "stage": "验证",
        "title": "条目摘要自洽",
        "sub": "逐条重算叶子哈希并与路径根比对",
        "ref": "se/protocol.py:verify_entries",
        "out": "校验结论",
    },
    {
        "id": "recompute",
        "stage": "验证",
        "title": "链下完整性重算",
        "sub": "客户端据倒排列表独立重算命中集，查云端是否漏返回",
        "ref": "se/protocol.py:recompute_hits",
        "out": "重算命中集",
    },
    {
        "id": "onchain",
        "stage": "验证",
        "title": "链上回执",
        "sub": "合约比对索引根、重算命中集并返回交易回执",
        "ref": "se/chain/contract.py:SearchIndexVerifier._verifyResult",
        "out": "交易回执",
    },
    {
        "id": "rank",
        "stage": "验证",
        "title": "客户端融合排序",
        "sub": "验证后用原词与扩展词分别打分，依据两条排名重排已验证的集合",
        "ref": "se/expansion/selective.py:fuse_verified",
        "out": "下载顺序与命中依据",
    },
    {
        "id": "kem",
        "stage": "解密",
        "title": "KEM 开封",
        "sub": "用私钥解出该文档的 DEK；没被封装的文档在这一步被拒",
        "ref": "se/crypto/kem.py:decapsulate",
        "out": "每文档 DEK",
    },
    {
        "id": "decrypt",
        "stage": "解密",
        "title": "解密正文",
        "sub": "AES-CTR + HMAC 认证，得到明文",
        "ref": "se/crypto/primitives.py:unseal",
        "out": "明文字节",
    },
]

INGEST_STEPS: list[dict[str, Any]] = [
    {
        "id": "tokenize_doc",
        "stage": "客户端",
        "title": "分词与词频",
        "sub": "自定义分词 + 停用词过滤，得到 (词, 频次)",
        "ref": "se/index/tokenizer.py:Tokenizer.term_freq",
        "out": "词频表",
    },
    {
        "id": "dek",
        "stage": "客户端",
        "title": "生成每文档 DEK",
        "sub": "每篇文档一个独立数据密钥，不再共享 K_file",
        "ref": "se/crypto/kem.py:new_dek",
        "out": "32 字节 DEK",
    },
    {
        "id": "seal",
        "stage": "客户端",
        "title": "加密正文",
        "sub": "AES-CTR 加密 + HMAC-SHA256 认证（Encrypt-then-MAC）",
        "ref": "se/crypto/primitives.py:seal",
        "out": "密文 blob",
    },
    {
        "id": "pseudo",
        "stage": "客户端",
        "title": "文件名假名化",
        "sub": "docId = HMAC(K_docid, 文件名)，云端看不到真实文件名",
        "ref": "se/index/inverted_index.py:doc_pseudonym",
        "out": "16 字节 docId",
    },
    {
        "id": "upload",
        "stage": "云端",
        "title": "上传密文",
        "sub": "云端只落盘 blob 与清单，没有任何明文",
        "ref": "se/cloud.py:CloudServer.put_document",
        "out": "manifest 记录",
    },
    {
        "id": "index_add",
        "stage": "云端",
        "title": "写入加密倒排索引",
        "sub": "tag → (docId, tf) 写入倒排层，并更新上级哈希",
        "ref": "se/index/inverted_index.py:EncryptedInvertedIndex.add_document",
        "out": "新倒排条目",
    },
    {
        "id": "commit",
        "stage": "链上",
        "title": "索引承诺上链",
        "sub": "提交 Merkle 根与新 epoch，旧 epoch 陷门自动失效",
        "ref": "se/chain/contract.py:SearchIndexVerifier._commitIndex",
        "out": "上链交易",
    },
]

FLOWS: dict[str, dict[str, Any]] = {
    "search": {"title": "检索链路", "steps": SEARCH_STEPS},
    "ingest": {"title": "入库链路", "steps": INGEST_STEPS},
}

_cache: dict[str, dict[str, Any]] = {}


def _resolve(ref: str) -> Any:
    """把 "se/index/tokenizer.py:Tokenizer.tokenize" 解析成真实函数对象。"""
    path, _, attr = ref.partition(":")
    module = importlib.import_module(path.replace("/", ".").removesuffix(".py"))
    obj: Any = module
    for part in attr.split("."):
        obj = getattr(obj, part)
    return obj


def _source_of(ref: str, max_lines: int = 90) -> dict[str, Any]:
    obj = _resolve(ref)
    try:
        lines, start = inspect.getsourcelines(obj)
        file = inspect.getsourcefile(obj) or ""
    except (OSError, TypeError) as exc:                      # 例如被装饰器包裹
        return {"file": ref.split(":")[0], "line": 0, "code": f"# 源码不可用：{exc}",
                "lines": 0, "truncated": False}

    text = textwrap.dedent("".join(lines)).rstrip()
    all_lines = text.splitlines()
    truncated = len(all_lines) > max_lines
    body = "\n".join(all_lines[:max_lines])
    if truncated:
        body += f"\n# … 其余 {len(all_lines) - max_lines} 行省略（完整见 {ref.split(':')[0]}）"

    try:
        rel = Path(file).resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        rel = ref.split(":")[0]

    return {"file": rel, "symbol": ref.split(":", 1)[1], "line": start,
            "code": body, "lines": len(all_lines), "truncated": truncated}


def describe(flow: str = "search") -> dict[str, Any]:
    """返回整条流水线：步骤元数据 + 每一步的真实源码（带缓存）。"""
    key = flow if flow in FLOWS else "search"
    if key in _cache:
        return _cache[key]

    spec = FLOWS[key]
    steps = []
    for order, step in enumerate(spec["steps"], start=1):
        item = {"order": order, **{k: v for k, v in step.items() if k != "ref"},
                "ref": step["ref"]}
        item.update(_source_of(step["ref"]))
        steps.append(item)

    payload = {
        "flow": key,
        "title": spec["title"],
        "steps": steps,
        "root": ROOT.name,
        "generated_at": __import__("time").strftime("%Y-%m-%d %H:%M:%S"),
    }
    _cache[key] = payload
    return payload
