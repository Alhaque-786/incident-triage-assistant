"""Lexical TF-IDF retrieval over runbooks and prior incidents (stdlib only).

Deliberately simple and inspectable: every retrieved document carries a score
that is written to the trace, so a reviewer can see *why* a document was cited.
"""
from __future__ import annotations

import math
import re
from collections import Counter

STOPWORDS = set(
    "a an the and or of to in on for is are was were be been it this that with as at by from "
    "we our us i you they he she its not no can cant can't do does did have has had but if so "
    "since about after before into than then there their them pls please just some any all".split()
)


def tokenize(text: str) -> list[str]:
    toks = re.findall(r"[a-z0-9]+", text.lower())
    return [t for t in toks if t not in STOPWORDS and len(t) > 1]


class Retriever:
    def __init__(self, knowledge: dict):
        self.docs = []
        for rb in knowledge["runbooks"]:
            self.docs.append({
                "id": rb["id"], "kind": "runbook", "title": rb["title"],
                "text": f'{rb["title"]} {" ".join(rb["tags"])} {rb["body"]}',
                "body": rb["body"],
            })
        for inc in knowledge["prior_incidents"]:
            self.docs.append({
                "id": inc["id"], "kind": "prior_incident", "title": inc["title"],
                "text": f'{inc["title"]} {inc["service"]} {inc["summary"]}',
                "body": inc["summary"], "status": inc["status"],
                "service": inc["service"], "severity": inc["severity"],
                "opened_at": inc["opened_at"],
            })
        self.tf = [Counter(tokenize(d["text"])) for d in self.docs]
        n = len(self.docs)
        df = Counter(t for tf in self.tf for t in tf)
        self.idf = {t: math.log((n + 1) / (c + 1)) + 1 for t, c in df.items()}
        self.vecs = [self._vec(tf) for tf in self.tf]

    def _vec(self, tf: Counter) -> dict:
        v = {t: c * self.idf.get(t, 0.0) for t, c in tf.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {t: x / norm for t, x in v.items()}

    def search(self, query: str, k: int = 5, min_score: float = 0.05) -> list[dict]:
        q = self._vec(Counter(tokenize(query)))
        scored = []
        for doc, vec in zip(self.docs, self.vecs):
            s = sum(w * vec.get(t, 0.0) for t, w in q.items())
            if s >= min_score:
                scored.append({**{k_: v for k_, v in doc.items() if k_ != "text"}, "score": round(s, 3)})
        scored.sort(key=lambda d: d["score"], reverse=True)
        return scored[:k]

    def get(self, doc_id: str) -> dict | None:
        return next((d for d in self.docs if d["id"] == doc_id), None)

    def similarity(self, a: str, b: str) -> float:
        va, vb = self._vec(Counter(tokenize(a))), self._vec(Counter(tokenize(b)))
        return sum(w * vb.get(t, 0.0) for t, w in va.items())
