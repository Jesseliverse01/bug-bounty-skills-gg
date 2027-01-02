#!/usr/bin/env python3
"""GitHub dupe corpus: known issues block the draft.

Some programs pay only for what is not already public. The
Ethereum Foundation program is explicit: a bug covered by an
open issue or pull request, a forum post, or a public message
is not eligible. Hunting there without a corpus of the target
repos' issues and PRs is hunting blindfolded, so this lane
ingests issue/PR records into the dupe corpus shape and checks
a candidate against them before any draft opens.

Ingest works from records the owner supplies (an export, a
fixture, or the output of an already approved fetch route).
This module holds no credentials and makes no network calls.
An empty corpus is incomplete, never clean, and a known match
blocks the draft the same way the existing dupe gate does.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

STOPWORDS = {
    "the", "a", "an", "in", "on", "of", "to", "for", "and",
    "or", "is", "are", "when", "with", "without", "after",
    "before", "this", "that", "it", "be", "can", "not",
}
MATCH_THRESHOLD = 0.45
STRONG_THRESHOLD = 0.7


def tokenize(text):
    words = re.findall(r"[a-z0-9][a-z0-9_./-]*",
                       str(text or "").lower())
    return {w.strip("./-") for w in words
            if len(w) > 2 and w not in STOPWORDS}


def _fingerprint(tokens):
    joined = " ".join(sorted(tokens)).encode()
    return hashlib.sha256(joined).hexdigest()[:16]


def ingest(bundle):
    """Normalize issue/PR records into corpus documents.

    Records arrive as dicts with repo, number, title, and
    optionally body, state, kind (issue or pr), url, labels.
    Duplicates of the same repo and number collapse to one
    document. Malformed records are counted, not silently
    dropped, so the denominator stays honest.
    """
    bundle = bundle or {}
    records = bundle.get("records") or bundle.get("items") or []
    docs = {}
    malformed = 0
    for record in records:
        record = record or {}
        repo = str(record.get("repo") or "").strip()
        title = str(record.get("title") or "").strip()
        number = record.get("number")
        if not repo or not title or number is None:
            malformed += 1
            continue
        doc_id = f"{repo}#{number}"
        if doc_id in docs:
            continue
        tokens = tokenize(
            title + " " + str(record.get("body") or ""))
        docs[doc_id] = {
            "id": doc_id,
            "repo": repo,
            "number": number,
            "kind": str(record.get("kind") or "issue"),
            "state": str(record.get("state") or "open"),
            "title": title,
            "url": record.get("url") or "",
            "labels": list(record.get("labels") or []),
            "tokens": sorted(tokens),
            "fingerprint": _fingerprint(tokens),
        }
    corpus = [docs[key] for key in sorted(docs)]
    return {"verdict": "ingested" if corpus else "empty",
            "corpus": corpus, "count": len(corpus),
            "malformed": malformed,
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def _similarity(candidate_tokens, doc_tokens):
    if not candidate_tokens or not doc_tokens:
        return 0.0
    overlap = len(candidate_tokens & doc_tokens)
    union = len(candidate_tokens | doc_tokens)
    jaccard = overlap / union if union else 0.0
    containment = overlap / len(candidate_tokens)
    return round(max(jaccard, containment * 0.8), 4)


def check(bundle):
    """Check a candidate finding against the known-issue corpus.

    A match at or above the threshold means the bug is already
    public in that repo, which blocks the draft on programs
    that exclude known issues. No corpus means incomplete,
    never a clean bill.
    """
    bundle = bundle or {}
    candidate = bundle.get("candidate") or {}
    title = str(candidate.get("title") or "").strip()
    if not title:
        return {"verdict": "rejected",
                "reason": "candidate title required",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    corpus = bundle.get("corpus")
    if corpus is None:
        corpus = ingest(bundle)["corpus"]
    if not corpus:
        return {"verdict": "incomplete",
                "reason": "empty known-issue corpus; "
                          "incomplete is not clean",
                "matches": [], "draft_blocked": True,
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    candidate_tokens = tokenize(
        title + " " + str(candidate.get("body") or ""))
    matches = []
    for doc in corpus:
        score = _similarity(candidate_tokens,
                            set(doc.get("tokens") or []))
        if score >= MATCH_THRESHOLD:
            matches.append({
                "id": doc.get("id"), "title": doc.get("title"),
                "url": doc.get("url") or "",
                "state": doc.get("state"),
                "score": score,
                "band": "strong" if score >= STRONG_THRESHOLD
                else "possible"})
    matches.sort(key=lambda m: -m["score"])
    if matches:
        return {"verdict": "known-issue-match",
                "reason": "candidate matches a public issue "
                          "or PR; known issues are ineligible "
                          "on programs that exclude them",
                "matches": matches, "draft_blocked": True,
                "corpus_size": len(corpus),
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    return {"verdict": "no-known-match",
            "reason": "no corpus document matched the "
                      "candidate above threshold",
            "matches": [], "draft_blocked": False,
            "corpus_size": len(corpus),
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    if bundle.get("candidate"):
        return check(bundle)
    return ingest(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("ingest", "check", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    handler = {"ingest": ingest, "check": check,
               "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(bundle), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
