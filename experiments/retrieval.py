"""E9. Compare query budgets and fusion on the bundled synthetic documents."""
import math
import sys
import tempfile
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from experiments.bench import QUERIES, System, f1, ground_truth, load_corpus  # noqa: E402

# Explicit evaluation judgments for these files only. Never supplied to the searcher.
TOPICS = {
    "并发症": ("糖尿病眼、肾或足部并发症", [1, 2, 4, 9]),
    "口服药": ("口服降糖药使用或联用", [1, 3]),
    "征信": ("信用记录上报或查询", [5, 8]),
    "盗刷": ("支付欺诈识别或银行卡盗刷处置", [7, 10]),
    "可疑交易": ("拆分转账与反洗钱报告", [6]),
    "隐私保护": ("个人金融信息的安全管理", [12]),
}
# label, expansion, extra tags, fusion
STRATEGIES = (
    ("仅原词", False, None, False),
    ("完整扩展", True, None, False),
    ("完整＋融合", True, None, True),
    ("精选2", True, 2, False),
    ("精选2＋融合", True, 2, True),
    ("精选4＋融合", True, 4, True),
)


def ndcg3(scores, relevant):
    """Expected binary nDCG@3 with ties averaged over the entire tied block."""
    weights = [1 / math.log2(i + 2) for i in range(3)]
    ideal = sum(weights[:len(relevant)])
    blocks = defaultdict(list)
    for name, value in scores.items():
        blocks[value].append(int(name in relevant))
    actual = 0.0
    pos = 0
    for score in sorted(blocks, reverse=True):
        block = blocks[score]
        actual += sum(block) / len(block) * sum(weights[pos:pos + len(block)])
        pos += len(block)
        if pos >= 3:
            break
    return actual / ideal if ideal else 0.0


def evaluation():
    docs = load_corpus()
    numbers = {int(name[3:5]): name for name in docs}
    if len(docs) != 12 or set(numbers) != set(range(1, 13)):
        raise ValueError("请使用原始的 12 篇合成样例")
    literal = {q: ground_truth(docs, q) for q in QUERIES}
    topics = {q: {numbers[n] for n in ids} for q, (_, ids) in TOPICS.items()}
    with tempfile.TemporaryDirectory() as tmp:
        s = System(Path(tmp), docs=docs)
        for task, labels in (("字面", literal), ("专题", topics)):
            expected = {}
            for label, enabled, budget, rank in STRATEGIES:
                s.user.settings = replace(s.settings, expansion_enabled=enabled)
                rows = []
                for query, truth in labels.items():
                    res = s.user.search(query, budget=budget, rerank=rank, limit=1)
                    if not res["verification"]["ok"]:
                        raise RuntimeError((query, res["verification"]["reasons"]))
                    names = s.owner.manifest
                    found = {names[d] for d in res["order"]}
                    if rank and (query, budget) in expected and expected[query, budget] != found:
                        raise AssertionError("融合前后集合发生变化")
                    if enabled:
                        expected[query, budget] = found
                    values = ({d: r["score"] for d, r in res["ranking"].items()} if rank
                              else res["bundle"]["scores"])
                    scores = {names[d]: values[d] for d in res["order"]}
                    rows.append((query, len(res["trapdoor"]["tags"]), len(found),
                                 len(found & truth), len(truth), ndcg3(scores, truth),
                                 "、".join(sorted(n[3:5] for n in found)) or "无"))
                yield task, label, rows


def summary(rows):
    tags, hits, tp, relevant, gain = (sum(row[i] for row in rows) for i in range(1, 6))
    p, r = tp / hits if hits else 0, tp / relevant if relevant else 0
    return tags, hits, tp, p, r, f1(p, r), gain / len(rows)


def report():
    table = ["# E9　查询标签预算与客户端融合排序", "",
             "在项目根目录运行 `python -X utf8 experiments/retrieval.py`。使用临时索引和本地模拟链，"
             "与演示数据库隔离。两组各 6 个查询，每组测试 6 个设置，共 72 次检索。每次均检查验证结果。", "",
             "## 汇总", "",
             "|任务|策略|标签总数|命中总数|相关命中|精确率|召回率|F1|nDCG@3|",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    details = []
    for task, label, rows in evaluation():
        a, b, c, p, r, f, n = summary(rows)
        table.append(f"|{task}|{label}|{a}|{b}|{c}|{p:.3f}|{r:.3f}|{f:.3f}|{n:.3f}|")
        for q, tags, hits, tp, rel, gain, ids in rows:
            details.append(f"|{task}|{label}|{q}|{tags}|{hits}|{tp}/{rel}|{gain:.3f}|{ids}|")
    table.extend(["", "## 如何读表", "",
                  "字面组沿用 E3 的 6 个查询，以正文归一化后包含原词为准。专题组使用下列预设二元标签，"
                  "按文档正文和检索意图指定。它们只用于评分，没有独立标注者或外部测试集。两组的查询和标准均不同，只在组内比较策略。",
                  "", "标签数先在单次查询内去重，再跨查询相加。精选 2 和 4 限制额外标签数，原词保留。"
                  "同一预算下，融合只改次序。精确率、召回率和 F1 由所有查询的累计计数计算。"
                  "nDCG@3 按二元相关性、对数位置折损逐查询归一化后取均值，同分区间按相关比例计算期望，空结果记零。"
                  "旧排序采用返回的四位小数得分，融合采用本地分数。评分使用全部已验证的命中编号与实验拥有者的文件名映射，每次最多下载验证首篇。"
                  "标签数衡量通信中的标签用量，无法直接换算为攻击成功率或隐私保证。",
                  "", "## 专题相关性定义", "", "|查询|目标|相关文档编号|", "|---|---|---|"])
    for q, (intent, ids) in TOPICS.items():
        table.append(f"|{q}|{intent}|{'、'.join(f'{i:02}' for i in ids)}|")
    table.extend(["", "## 逐项复核", "", "|任务|策略|查询|标签|命中|相关命中/相关总数|nDCG@3|命中编号（升序）|",
                  "|---|---|---|---:|---:|---:|---:|---|", *details, ""])
    return "\n".join(table)


if __name__ == "__main__":
    path = ROOT / "docs" / "检索对照.md"
    path.write_text(report(), encoding="utf-8")
    print(path)
