// 分词器 —— 逐行对齐 se/index/tokenizer.py。
//
// 索引端与查询端必须用同一份词典、同一套规则，否则同一句话算出来的
// tag 不同，陷门就查不到。所以这里连"嵌套词也入索引"这种细节都照搬。

const CJK_RE = /[\u4e00-\u9fff]/;
const RUN_RE = /[a-z0-9\u4e00-\u9fff]+/g;

const STOPWORDS = new Set(`
的 了 和 是 在 有 与 及 或 等 中 对 为 上 下 也 就 都 而 之 其 该 被 将 并 但 于 由 从 到 随
后 前 内 外 时 目前 其中 因此 以及 一个 我们 他们 可以 通过 进行 相关 情况 方面 主要 表示
近日 出现 伴有 提示 考虑 建议 需要 具有 由于 如果 并且 或者 这是 以上 以下 左右
a an the of and or to in on for with by is are was were be been this that these those
`.trim().split(/\s+/));

export class Tokenizer {
  /**
   * @param {string[]} lexicon 领域词典
   * @param {object} opts maxWordLen / useStopwords
   */
  constructor(lexicon, opts = {}) {
    this.lexicon = new Set(lexicon.map((t) => t.trim().toLowerCase()).filter(Boolean));
    this.maxWordLen = Math.max(1, opts.maxWordLen ?? 6);
    this.useStopwords = opts.useStopwords ?? true;
  }

  static normalize(text) {
    return text.normalize("NFKC").replace(/[\u200b\ufeff]/g, "").toLowerCase();
  }

  tokenize(text) {
    const normalized = Tokenizer.normalize(text);
    const tokens = [];
    const runs = normalized.match(RUN_RE) || [];
    for (const run of runs) tokens.push(...this.segmentRun(run));
    return tokens.filter((t) => this.keep(t));
  }

  keep(term) {
    if (!term) return false;
    if (/^[0-9]+$/.test(term)) return false;          // 纯数字噪声大
    if (this.useStopwords && STOPWORDS.has(term)) return false;
    if (isAscii(term)) return term.length >= 2;
    return true;
  }

  segmentRun(run) {
    const out = [];
    let buf = [];

    const flush = () => {
      if (!buf.length) return;
      const seg = buf.join("");
      if (seg.length === 1) out.push(seg);
      else for (let i = 0; i < seg.length - 1; i++) out.push(seg.slice(i, i + 2));
      buf = [];
    };

    let i = 0;
    const n = run.length;
    while (i < n) {
      let hit = "";
      const upper = Math.min(this.maxWordLen, n - i);
      for (let size = upper; size >= 1; size--) {
        const cand = run.slice(i, i + size);
        if (this.lexicon.has(cand)) { hit = cand; break; }
      }
      if (hit) {
        flush();
        out.push(hit);
        // 嵌套词：长词包含的短词也要入索引，否则搜"糖尿病"会漏掉
        // 只写了"2型糖尿病"的文档
        if (CJK_RE.test(hit) && hit.length >= 3) {
          for (let size = hit.length - 1; size >= 2; size--) {
            for (let k = 0; k <= hit.length - size; k++) {
              const inner = hit.slice(k, k + size);
              if (inner !== hit && this.lexicon.has(inner)) out.push(inner);
            }
          }
        }
        i += hit.length;
        continue;
      }
      const ch = run[i];
      if (isAscii(ch)) {
        let j = i;
        while (j < n && isAscii(run[j])) j++;
        flush();
        out.push(run.slice(i, j));
        i = j;
      } else {
        buf.push(ch);
        i++;
      }
    }
    flush();
    return out;
  }

  /** 去重且保序 */
  terms(text) {
    const seen = new Set();
    const out = [];
    for (const t of this.tokenize(text)) {
      if (!seen.has(t)) { seen.add(t); out.push(t); }
    }
    return out;
  }

  /** 词频（保留重复） */
  termFreq(text) {
    const tf = {};
    for (const t of this.tokenize(text)) tf[t] = (tf[t] || 0) + 1;
    return tf;
  }
}

const isAscii = (s) => {
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 127) return false;
  return true;
};

/** 解析词典文本（每行一个词，# 开头为注释）。 */
export function parseLexicon(text) {
  return text.split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
}
