"""E8：只记录聚合计数，不保存标签、文档标识或密钥。"""
from collections import Counter
from math import log2


def bucket(n, policy):
    if policy == "原始" or n == 0:
        return n
    if policy == "二次幂":
        return 1 << (n - 1).bit_length()
    if policy == "四槽对齐":
        return (n + 3) // 4 * 4
    raise ValueError(policy)


def profile(lengths, policy):
    counts = Counter(bucket(n, policy) for n in lengths)
    total = sum(counts.values())
    slots = sum(n * count for n, count in counts.items())
    entropy = -sum(c / total * log2(c / total) for c in counts.values())
    return len(counts), slots, slots / sum(lengths), entropy


def report(traces, lengths):
    lines = ["## E8 扩展与访问模式（离线模拟）", "",
             "| 查询 | 标签数 关→开 | 命中数 关→开 |",
             "| --- | --- | --- |"]
    for q, (a, b) in traces[0].items():
        c, d = traces[1][q]
        lines.append(f"| {q} | {a}→{c} | {b}→{d} |")
    lines += ["", "| 倒排长度策略 | 长度种类 | 总槽位 | 槽位倍率 | 长度熵 bit |",
              "| --- | --- | --- | --- | --- |"]
    for policy in ("原始", "二次幂", "四槽对齐"):
        k, slots, ratio, h = profile(lengths, policy)
        lines.append(f"| {policy} | {k} | {slots} | {ratio:.3f} | {h:.3f} |")
    lines += ["", "均匀抽取索引条目，按长度分布计算香农熵。槽位按文档引用计，未测压缩后字节。"
              "仅模拟长度取整，真实访问集合仍可见。详见[评估说明](泄露评估.md)。"]
    return "\n".join(lines)
