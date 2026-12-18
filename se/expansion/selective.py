"""Local term selection and rank fusion. No query words or weights go to the cloud."""
from math import log1p
from .embedding import CooccurrenceExpander


def select_terms(groups, pipeline, budget):
    """Budget counts distinct extra tags across the query, never the base terms."""
    if budget is not None and (type(budget) is not int or not 0 <= budget <= 64):
        raise ValueError("额外标签预算须为 0 至 64 的整数")
    base = {g["base"] for g in groups}
    pool = {c["term"] for g in groups for c in g["candidates"]}
    if budget is None:
        return groups, len(pool)
    vectors = next((e.vectors for e in pipeline.expanders
                    if isinstance(e, CooccurrenceExpander) and e.vectors), {})
    queues = []
    for g in groups:
        def priority(c):
            word = c["term"]
            sim = CooccurrenceExpander._cosine(vectors.get(g["base"], {}), vectors.get(word, {}))
            return (-c["weight"], -round(sim, 8), word)
        queues.append(sorted([c for c in g["candidates"] if c["term"] not in base and
                              (not vectors or c["term"] in vectors)], key=priority))
    selected = set()
    # One additional candidate per group per round, until the shared budget runs out.
    while len(selected) < budget:
        before = len(selected)
        for queue in queues:
            choice = next((c["term"] for c in queue if c["term"] not in selected), None)
            if choice is not None:
                selected.add(choice)
                if len(selected) == budget:
                    break
        if len(selected) == before:
            break
    # A base term from a different group must not silently relax AND at zero budget.
    return [{"base": g["base"], "candidates": [c for c in g["candidates"]
             if c["term"] == g["base"] or c["term"] in selected]} for g in groups], len(pool)


def _ranks(scores):
    """Competition ranks: equal scores get the same contribution."""
    order = sorted(scores, key=lambda d: -scores[d])
    rank, prev, result = 0, None, {}
    for position, doc in enumerate(order, 1):
        if scores[doc] != prev:
            rank, prev = position, scores[doc]
        result[doc] = rank
    return result


def fuse_verified(bundle, groups):
    """Rebuild both rankings from verified posting lists. Never change membership."""
    postings = {e["tag"]: e["docs"] if e["present"] else {} for e in bundle["entries"]}
    original, expanded, details = {}, {}, {}
    for doc in bundle["hits"]:
        raw, broad, matched, originals = 0.0, 0.0, [], []
        for group, tags in zip(groups, bundle["groups"], strict=True):
            best = 0.0
            for candidate, tag in zip(group["candidates"], tags, strict=True):
                tf = postings[tag].get(doc)
                if tf is None:
                    continue
                strength = 1.0 + log1p(tf)
                term = candidate["term"]
                matched.append(term)
                if term == group["base"]:
                    originals.append(term)
                    raw += strength
                best = max(best, candidate["weight"] * strength)
            broad += best
        if originals and (bundle["mode"] == "OR" or len(originals) == len(groups)):
            original[doc] = raw
        expanded[doc] = broad
        details[doc] = {"original": originals, "terms": list(dict.fromkeys(matched))}
    exact_rank, broad_rank = _ranks(original), _ranks(expanded)
    for doc, row in details.items():
        a, b = exact_rank.get(doc), broad_rank[doc]
        row.update(original_rank=a, expanded_rank=b,
                   score=(1 / (60 + a) if a else 0) + 1 / (60 + b))
    order = sorted(details, key=lambda d: (-details[d]["score"], d))
    return order, details
