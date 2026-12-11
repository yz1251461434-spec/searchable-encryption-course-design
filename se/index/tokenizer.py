"""自定义分词器：最大正向匹配（词典）+ 二元组回退 + 停用词过滤。

题目允许"文件与关键词的分词算法可自行定义"，这里定义一套面向中英混排
医疗/金融文本的规则：

1. 归一化：NFKC 全角转半角、统一小写、去除零宽字符；
2. 按字符类别切分为 CJK 片段与拉丁/数字片段；
3. CJK 片段用**最大正向匹配**在领域词典里贪心切词（词长上限 6）；
4. 词典未覆盖的连续片段回退为**二元组（bigram）**，单字保留单字；
5. 过滤停用词与纯标点，英文词长 ≥ 2；
6. 保留原序与重复（用于计算词频 tf），去重由调用方处理。

注意：索引端与查询端必须使用同一份词典与同一套规则，否则陷门对不上。
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Dict, Iterable, List

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
RUN_RE = re.compile(r"[a-z0-9\u4e00-\u9fff]+")     # 允许"2型糖尿病"这类混排整体处理

STOPWORDS = set("""
的 了 和 是 在 有 与 及 或 等 中 对 为 上 下 也 就 都 而 之 其 该 被 将 并 但 于 由 从 到 随
后 前 内 外 时 目前 其中 因此 以及 一个 我们 他们 可以 通过 进行 相关 情况 方面 主要 表示
近日 出现 伴有 提示 考虑 建议 需要 具有 由于 如果 并且 或者 这是 以上 以下 左右
a an the of and or to in on for with by is are was were be been this that these those
""".split())

from ..config import LEXICON_PATH as DEFAULT_LEXICON


class Tokenizer:
    def __init__(self, lexicon: Iterable[str] | None = None, max_word_len: int = 6,
                 use_stopwords: bool = True,
                 extra_files: Iterable[str | Path] | None = None):
        """extra_files：额外词典（如 lexicon_mining 挖出的候选词），与主词典合并。

        索引端与查询端必须传同一组 extra_files，否则陷门对不上。
        """
        terms = set()
        path = DEFAULT_LEXICON
        if lexicon is None and path.exists():
            terms.update(t.strip() for t in path.read_text(encoding="utf-8").splitlines()
                         if t.strip() and not t.startswith("#"))
        elif lexicon is not None:
            terms.update(x.strip() for x in lexicon if x.strip())

        for extra in (extra_files or []):
            extra_path = Path(extra)
            if extra_path.exists():
                terms.update(t.strip() for t in extra_path.read_text(encoding="utf-8").splitlines()
                             if t.strip() and not t.startswith("#"))
        self.lexicon: set[str] = {t.lower() for t in terms if t}
        self.max_word_len = max(1, max_word_len)
        self.use_stopwords = use_stopwords

    # ------------------------------------------------------------ 归一化
    @staticmethod
    def normalize(text: str) -> str:
        text = unicodedata.normalize("NFKC", text)
        text = text.replace("\u200b", "").replace("\ufeff", "")
        return text.lower()

    # ------------------------------------------------------------ 分词
    def tokenize(self, text: str) -> List[str]:
        text = self.normalize(text)
        tokens: List[str] = []
        for run in RUN_RE.findall(text):
            tokens.extend(self._segment_run(run))
        return [t for t in tokens if self._keep(t)]

    def _keep(self, term: str) -> bool:
        if not term:
            return False
        if term.isdigit():                      # 纯数字（如 150、2024）噪声大，不入索引
            return False
        if self.use_stopwords and term in STOPWORDS:
            return False
        if term.isascii():
            return len(term) >= 2
        return True

    def _segment_run(self, run: str) -> List[str]:
        """混合片段分词：先试词典最大匹配，未命中则拉丁词整体保留 / 汉字进缓冲做二元组。"""
        out: List[str] = []
        buf: List[str] = []

        def flush() -> None:
            if not buf:
                return
            seg = "".join(buf)
            if len(seg) == 1:
                out.append(seg)
            else:                               # 二元组回退
                out.extend(seg[i:i + 2] for i in range(len(seg) - 1))
            buf.clear()

        i, n = 0, len(run)
        while i < n:
            hit = ""
            upper = min(self.max_word_len, n - i)
            for size in range(upper, 0, -1):
                cand = run[i:i + size]
                if cand in self.lexicon:
                    hit = cand
                    break
            if hit:
                flush()
                out.append(hit)
                # 嵌套词索引："2型糖尿病" 同时产出 "糖尿病"，否则搜"糖尿病"
                # 漏掉只写了"2型糖尿病"的文档（中文长词包含短词的常见情况）
                if CJK_RE.search(hit) and len(hit) >= 3:
                    for size in range(len(hit) - 1, 1, -1):
                        for k in range(len(hit) - size + 1):
                            inner = hit[k:k + size]
                            if inner != hit and inner in self.lexicon:
                                out.append(inner)
                i += len(hit)
                continue
            ch = run[i]
            if ch.isascii():
                j = i
                while j < n and run[j].isascii():
                    j += 1
                flush()
                out.append(run[i:j])
                i = j
            else:
                buf.append(ch)
                i += 1
        flush()
        return out

    # ------------------------------------------------------------ 便捷方法
    def terms(self, text: str) -> List[str]:
        """去重且保序。"""
        seen, out = set(), []
        for t in self.tokenize(text):
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out

    def term_freq(self, text: str) -> Dict[str, int]:
        tf: Dict[str, int] = {}
        for t in self.tokenize(text):
            tf[t] = tf.get(t, 0) + 1
        return tf


def build_lexicon_from_corpus(texts: Iterable[str], min_freq: int = 2,
                             n_range=(2, 4)) -> set[str]:
    """无监督候选词挖掘（n-gram 频次 + 邻接熵简化版），用于扩充领域词典。

    课程设计中作为"自定义分词"的辅助工具：先统计高频 n-gram，再由人工确认
    写入 data/lexicon.txt，避免把噪声词塞进索引。
    """
    counter: Dict[str, int] = {}
    for text in texts:
        for run in RUN_RE.findall(Tokenizer.normalize(text)):
            if not CJK_RE.search(run):
                continue
            for size in range(n_range[0], min(n_range[1], len(run)) + 1):
                for i in range(len(run) - size + 1):
                    counter[run[i:i + size]] = counter.get(run[i:i + size], 0) + 1
    return {w for w, c in counter.items() if c >= min_freq and len(w) >= 2}
