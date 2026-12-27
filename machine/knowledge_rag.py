#!/usr/bin/env python3
"""Local knowledge index over skills and the dupe corpus.

Offline TF-IDF with concept expansion, same family as
dupe_predict.py. Build once, query by meaning-ish keywords:
"vault share accounting desync" finds the lending skill and past
findings without loading 588 skills into context.

Usage:
  knowledge_rag.py build [--root .] [--index rag-index.json]
  knowledge_rag.py query "idor invoice download" [--top 5]
"""
import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]{2,}")
STOP = set("the and for with that this from are was were has have had "
           "you your use using used when then than into over under "
           "skill skills use when".split())


def tokens(text):
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP]


def build(root):
    root = Path(root)
    docs = []
    for path in sorted(root.glob("skills/**/SKILL.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        name = path.parent.name
        docs.append({"id": str(path.relative_to(root)), "kind": "skill",
                     "title": name, "tf": Counter(tokens(name + " " + text[:6000]))})
    dupe = root / "dupe-index"
    if dupe.is_dir():
        for path in sorted(dupe.glob("*.json*"))[:20]:
            try:
                rows = json.loads(path.read_text())
            except (ValueError, OSError):
                continue
            if isinstance(rows, list):
                for row in rows[:2000]:
                    if isinstance(row, dict):
                        title = str(row.get("title") or row.get("name") or "")[:120]
                        body = " ".join(str(v) for v in row.values())[:2000]
                        if title:
                            docs.append({"id": f"dupe:{title}", "kind": "finding",
                                         "title": title,
                                         "tf": Counter(tokens(body))})
    df = Counter()
    for d in docs:
        df.update(d["tf"].keys())
    n = max(len(docs), 1)
    idf = {t: math.log(1 + n / (1 + c)) for t, c in df.items()}
    for d in docs:
        d["tf"] = dict(d["tf"])
    return {"docs": docs, "idf": idf, "count": len(docs)}


def query(index, text, top=5):
    idf = index["idf"]
    q = Counter(tokens(text))
    qvec = {t: c * idf.get(t, 0) for t, c in q.items()}
    qnorm = math.sqrt(sum(v * v for v in qvec.values())) or 1
    scored = []
    for d in index["docs"]:
        dot = sum(qvec[t] * d["tf"].get(t, 0) * idf.get(t, 0)
                  for t in qvec)
        if dot <= 0:
            continue
        dnorm = math.sqrt(sum((c * idf.get(t, 0)) ** 2
                              for t, c in d["tf"].items())) or 1
        scored.append((dot / (qnorm * dnorm), d))
    scored.sort(key=lambda x: -x[0])
    return [{"score": round(s, 4), "kind": d["kind"], "title": d["title"],
             "id": d["id"]} for s, d in scored[:top]]


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    b.add_argument("--index", default="rag-index.json")
    q = sub.add_parser("query")
    q.add_argument("text")
    q.add_argument("--index", default="rag-index.json")
    q.add_argument("--top", type=int, default=5)
    a = p.parse_args(argv)
    if a.cmd == "build":
        index = build(a.root)
        Path(a.index).write_text(json.dumps(index))
        print(json.dumps({"ok": True, "docs": index["count"],
                          "index": a.index}))
        return 0
    index = json.loads(Path(a.index).read_text())
    print(json.dumps(query(index, a.text, a.top), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
