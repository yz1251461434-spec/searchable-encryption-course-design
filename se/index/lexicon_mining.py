"""领域词典自动挖掘（无监督新词发现）。

课程要求里"自定义分词"通常是手写词典；手写词典的最大问题是**漏词**——
专业术语（"糖尿病视网膜病变""拆分交易""可疑交易报告"）不会自动出现在
里面，导致长词被切碎、召回下降。这里补一条无监督路线，用三个统计量
从语料里把候选术语挖出来：

1. **频次** freq(w)：出现太少的直接丢，避免噪声。
2. **凝固度（互信息）**
       MI(w) = min over split  log2  p(w) / (p(left)·p(right))
   一个"词"内部结合应该比随机拼凑紧得多。取所有切分点的最小值，
   保证任何一处切开都不够自然（"的糖"这类跨界组合会被压下去）。
3. **自由度（左右熵）**
       LE(w) = -Σ p(c|left) log2 p(c|left)
   一个词的左右邻居应该足够"杂"；如果左边永远是同一个字（"的糖尿病"
   只能接在"的"后面），说明它其实是个片段而不是独立词。

score = log2(1+freq) × MI_norm × min(LE, RE)

纯标准库实现，不依赖 jieba（组员环境装不上第三方包），也不依赖分词结果
（避免了"用分词结果挖词典、再用词典分词"的循环依赖）。
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Set, Tuple

CJK_RUN = re.compile(r"[\u4e00-\u9fff]+")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")

# 边界字：以这些字开头/结尾的 n-gram 基本不是术语
EDGE_STOP = set("的了和是在有与及或等中为上下也就都而之其该被将并但于由从到随后前内外时")
STOP_TERMS = {"我们", "他们", "可以", "一个", "没有", "以及", "因此", "其中", "进行",
              "相关", "情况", "方面", "主要", "表示", "出现", "伴有", "提示", "考虑",
              "建议", "需要", "具有", "由于", "如果", "并且", "或者", "这是", "以上",
              "以下", "左右", "目前", "同时", "根据", "对于", "关于", "通过"}


@dataclass
class Candidate:
    word: str
    freq: int
    mi: float
    entropy: float
    score: float

    def to_dict(self) -> dict:
        return {"word": self.word, "freq": self.freq, "mi": round(self.mi, 3),
                "entropy": round(self.entropy, 3), "score": round(self.score, 3)}


def _entropy(counter: Counter) -> float:
    total = sum(counter.values())
    if total <= 0:
        return 0.0
    ent = 0.0
    for count in counter.values():
        p = count / total
        ent -= p * math.log2(p)
    return ent


def _freq_of(piece: str, gram_freq: Counter, char_freq: Counter) -> int:
    """切分片段的频次：单字查字频，多字查 n-gram 频次。"""
    return char_freq[piece] if len(piece) == 1 else gram_freq[piece]


def _mutual_info(word: str, gram_freq: Counter, char_freq: Counter, total: int) -> float:
    """所有切分点上的最小互信息（对数底 2，单位 bit）。

    注意这里必须用**片段自身的频次**：切 "交易|监控" 时左边是"交易"，
    查字频表永远查不到（那是 n-gram），会让长词 MI 全变 0——这是手写
    PMI 最常见的坑。
    """
    if len(word) < 2:
        return 0.0
    p_word = gram_freq[word] / total
    best = float("inf")
    for i in range(1, len(word)):
        left, right = word[:i], word[i:]
        f_left = _freq_of(left, gram_freq, char_freq)
        f_right = _freq_of(right, gram_freq, char_freq)
        if f_left <= 0 or f_right <= 0 or p_word <= 0:
            return 0.0
        p_left = f_left / total
        p_right = f_right / total
        best = min(best, math.log2(p_word / (p_left * p_right)))
    return 0.0 if best == float("inf") else best


def collect(texts: Iterable[str], max_len: int = 6):
    """一遍扫描，统计 n-gram 频次与左右邻接分布。

    邻接统计必须在**保留标点的原始文本**上做：若先按"汉字连续段"切分，
    每个词的左邻都会退化成"段首"，左熵恒为 0，术语就全被误杀了。
    """
    gram_freq: Counter = Counter()
    char_freq: Counter = Counter()
    left: Dict[str, Counter] = defaultdict(Counter)
    right: Dict[str, Counter] = defaultdict(Counter)

    for raw in texts:
        text = "".join(raw.split())                 # 去掉空白，保留标点
        n = len(text)
        is_cjk = [bool(CJK_RE.match(ch)) for ch in text]
        for i in range(n):
            if not is_cjk[i]:
                continue
            char_freq[text[i]] += 1
            for size in range(2, max_len + 1):
                end = i + size
                if end > n or not all(is_cjk[i:end]):
                    break
                gram = text[i:end]
                gram_freq[gram] += 1
                left[gram][text[i - 1] if i > 0 else "^"] += 1
                right[gram][text[end] if end < n else "$"] += 1
    return gram_freq, char_freq, left, right


def mine(texts: Sequence[str], min_freq: int = 2, max_len: int = 6,
         min_mi: float = 1.0, min_entropy: float = 0.6,
         top_k: int = 200, existing: Set[str] | None = None) -> List[Candidate]:
    """挖掘候选术语。

    默认参数偏向"高置信、少而准"：频次≥2、凝固度≥1 bit、左右熵≥0.6。
    语料很小（课程语料只有几千字）时把 min_freq 降到 2 即可。
    """
    gram_freq, char_freq, left, right = collect(texts, max_len)
    total = sum(char_freq.values()) or 1
    existing = existing or set()

    out: List[Candidate] = []
    for word, freq in gram_freq.items():
        if freq < min_freq or len(word) < 2:
            continue
        if word in STOP_TERMS or word in existing:
            continue
        if word[0] in EDGE_STOP or word[-1] in EDGE_STOP:
            continue
        if len(set(word)) == 1:                    # "糖糖糖"这类重复字
            continue
        mi = _mutual_info(word, gram_freq, char_freq, total)
        if mi < min_mi:
            continue
        ent = min(_entropy(left[word]), _entropy(right[word]))
        if ent < min_entropy:
            continue
        # 长度越长、频次越高越可能是术语；熵越高说明独立使用能力越强
        score = math.log2(1 + freq) * mi * (1 + min(ent, 4.0))
        out.append(Candidate(word=word, freq=freq, mi=mi, entropy=ent, score=score))

    # 去重：如果长词包含的短词得分接近，优先保留长词（长词信息量更大）
    out.sort(key=lambda c: (c.score, len(c.word)), reverse=True)
    kept: List[Candidate] = []
    for cand in out:
        if any(cand.word != k.word and cand.word in k.word and k.score >= cand.score * 0.9
               for k in kept):
            continue
        kept.append(cand)
        if len(kept) >= top_k:
            break
    return kept


def load_corpus(paths: Iterable[str | Path]) -> List[str]:
    texts = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            texts.extend(f.read_text(encoding="utf-8") for f in sorted(path.glob("*.txt")))
        elif path.exists():
            texts.append(path.read_text(encoding="utf-8"))
    return texts


def write_lexicon(words: Iterable[str], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# 由 lexicon_mining.py 自动挖掘（频次 + 互信息 + 左右熵）"]
    lines.extend(sorted(set(words)))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def merge_into_lexicon(mined: Sequence[Candidate], path: str | Path) -> int:
    """把挖出的词追加进已有词典（不覆盖、不重复）。返回新增条数。"""
    p = Path(path)
    existing = []
    if p.exists():
        existing = [line.strip() for line in p.read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.startswith("#")]
    have = set(existing)
    added = [c.word for c in mined if c.word not in have]
    if added:
        p.write_text("\n".join(existing + added) + "\n", encoding="utf-8")
    return len(added)


def _main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="领域词典自动挖掘（新词发现）")
    ap.add_argument("--corpus", nargs="+", default=["data/corpus"], help="语料文件或目录")
    ap.add_argument("--min-freq", type=int, default=2)
    ap.add_argument("--max-len", type=int, default=6)
    ap.add_argument("--min-mi", type=float, default=1.0)
    ap.add_argument("--min-entropy", type=float, default=0.6)
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--write", default="", help="把候选词写到该文件")
    ap.add_argument("--merge", default="", help="把候选词并入该词典文件")
    args = ap.parse_args()

    from .tokenizer import Tokenizer
    texts = load_corpus(args.corpus)
    existing = set(Tokenizer().lexicon)
    cands = mine(texts, min_freq=args.min_freq, max_len=args.max_len,
                 min_mi=args.min_mi, min_entropy=args.min_entropy,
                 top_k=args.top, existing=existing)

    print(f"语料 {len(texts)} 篇，候选 {len(cands)} 个（已排除词典中已有词 {len(existing)} 个）")
    print(f"{'候选词':<12}{'频次':>5}{'凝固度':>9}{'自由度':>9}{'得分':>8}")
    for c in cands:
        print(f"{c.word:<12}{c.freq:>5}{c.mi:>9.2f}{c.entropy:>9.2f}{c.score:>8.2f}")

    if args.write:
        print("已写出:", write_lexicon([c.word for c in cands], args.write))
    if args.merge:
        print("新增词条:", merge_into_lexicon(cands, args.merge))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
