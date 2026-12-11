// 关键词扩展 —— 对齐 se/expansion/{dictionary,embedding,pipeline}.py。
//
// 三个来源按可信度加权融合：人工同义词 1.0 > 语料共现 0.7。
// 全部在浏览器本地完成，云端只看到扩展后的 tag 集合，看不到原始查询词。

export class DictionaryExpander {
  constructor(tsvText) {
    this.name = "dictionary";
    this.priority = 1.0;
    this.termToConcept = new Map();
    this.conceptTerms = new Map();
    if (tsvText) {
      for (const raw of tsvText.split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith("#") || !line.includes("\t")) continue;
        const [concept, terms] = line.split("\t");
        const items = terms.split(",").map((t) => t.trim()).filter(Boolean);
        this.conceptTerms.set(concept.trim(), items);
        for (const t of items) this.termToConcept.set(t, concept.trim());
      }
    }
  }

  get available() {
    return this.termToConcept.size > 0;
  }

  expand(term) {
    const concept = this.termToConcept.get(term);
    if (!concept) return [];
    return this.conceptTerms.get(concept)
      .filter((t) => t !== term)
      .map((t) => ({ term: t, weight: 0.9, source: this.name }));
  }
}

export class CooccurrenceExpander {
  constructor(model = {}, vocabulary = null) {
    this.name = "embedding";
    this.priority = 0.7;
    this.vectors = model.vectors || {};
    this.vocabulary = vocabulary ? new Set(vocabulary) : null;
  }

  static fromJSON(text, vocabulary = null) {
    const model = typeof text === "string" ? JSON.parse(text) : text;
    return new CooccurrenceExpander(model, vocabulary);
  }

  get available() {
    return Object.keys(this.vectors).length > 0;
  }

  static cosine(a, b) {
    if (!a || !b) return 0;
    let dot = 0;
    let na = 0;
    let nb = 0;
    for (const [k, v] of Object.entries(a)) {
      na += v * v;
      if (b[k] !== undefined) dot += v * b[k];
    }
    for (const v of Object.values(b)) nb += v * v;
    if (!na || !nb) return 0;
    return dot / (Math.sqrt(na) * Math.sqrt(nb));
  }

  expand(term, topK = 6, minWeight = 0.2) {
    const base = this.vectors[term];
    if (!base) return [];
    const scored = [];
    for (const [other, vec] of Object.entries(this.vectors)) {
      if (other === term || other.length < 2) continue;
      if (this.vocabulary && !this.vocabulary.has(other)) continue;
      const sim = CooccurrenceExpander.cosine(base, vec);
      if (sim >= minWeight) scored.push([other, sim]);
    }
    scored.sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1));
    return scored.slice(0, topK).map(([t, s]) => ({
      term: t, weight: Math.min(0.85, round4(s)), source: this.name,
    }));
  }
}

export class ExpansionPipeline {
  constructor(expanders, { topK = 8, minWeight = 0.25 } = {}) {
    this.expanders = expanders;
    this.topK = topK;
    this.minWeight = minWeight;
  }

  get names() {
    return this.expanders.filter((e) => e.available).map((e) => e.name);
  }

  /** score(t) = max over expanders of (w_e(t) * priority_e)，原词固定 1.0 */
  expand(baseTerms) {
    const base = [...new Set(baseTerms)].filter(Boolean);
    const scores = new Map();
    const sources = new Map();
    for (const t of base) {
      scores.set(t, 1.0);
      sources.set(t, ["query"]);
    }

    for (const expander of this.expanders) {
      if (!expander.available) continue;
      for (const term of base) {
        for (const cand of expander.expand(term)) {
          if (base.includes(cand.term)) continue;
          const s = cand.weight * expander.priority;
          if (s > (scores.get(cand.term) || 0)) scores.set(cand.term, s);
          const src = sources.get(cand.term) || [];
          if (!src.includes(cand.source)) src.push(cand.source);
          sources.set(cand.term, src);
        }
      }
    }

    const expanded = [...scores.entries()]
      .filter(([t, s]) => !base.includes(t) && s >= this.minWeight)
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .slice(0, this.topK);

    return [
      ...base.map((t) => ({ term: t, weight: 1.0, sources: ["query"] })),
      ...expanded.map(([t, s]) => ({ term: t, weight: round4(s), sources: sources.get(t) })),
    ];
  }
}

const round4 = (x) => Math.round(x * 10000) / 10000;
