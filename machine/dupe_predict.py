#!/usr/bin/env python3
"""Dupe prediction with local semantic scoring, stdlib only, offline.

Three signals are blended, because each one alone lies in a
different way:

  word TF-IDF     exact vocabulary overlap, sublinear TF, smoothed IDF
  concept cosine  root-cause concepts from a synonym ontology, so
                  "broken object level authorization" and "IDOR:
                  attacker reads victim invoice" land on the same
                  concept even with almost no shared words
  trigram TF-IDF  character trigrams, catches rephrasing, typos, and
                  compound identifiers word tokenizing splits apart

This is not a neural embedding and does not claim to be one. It is a
deterministic local approximation: same input, same score, no model
download, no network. Quality is measured, not asserted: run
`dupe_predict.py eval` for precision/recall on labeled paraphrase
pairs (dupe phrased differently vs same-vocabulary different root
cause). The labeled set is small and author-written, so treat the
numbers as a regression floor, not field accuracy.

Corpus, in order:
  - dupe-index/index.json entries (945 known patterns by name,
    keywords, one-line description)
  - full text of every SKILL.md in this repo (skills/**), so the
    check reads bodies, not just titles. --no-full-text skips it.
  - optional local pointers: --corpus PATH (repeatable) takes a
    .md/.txt file, a .json list of {id/title, text/description}
    objects, or a directory scanned for .md/.txt files.

Every neighbour carries why it matched: shared root-cause concepts
and the strongest shared terms. A band is a prompt to read the
neighbour and diff root causes, not a ruling.

Verdict bands on the blended top score:
  >= 0.55  likely-dupe     read the neighbour before writing more
  >= 0.35  possible-dupe   diff the scope by hand
  >= 0.18  weak-overlap    probably a cousin, not a twin
  <  0.18  likely-novel    no close neighbour in this corpus

Usage:
  dupe_predict.py "stored xss in admin comment moderation"
  dupe_predict.py --query-file draft.md --top 5 --json
  dupe_predict.py --corpus reports.json "..."
  dupe_predict.py eval
  dupe_predict.py self-test

Exit codes: 0 ok, 2 bad input. No network.
"""

import argparse
import csv
import gzip
import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_INDEX = REPO / "dupe-index" / "index.json"
DEFAULT_SKILLS = REPO / "skills"
STOPWORDS = frozenset(
    "a an and are as at be by for from in into is it of on or that "
    "the this to via with without within".split())
TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]*")

# Root-cause concept ontology. Each concept lists surface phrases
# that mean the same broken thing. Matching is substring on
# normalized text plus token membership for single words, so
# paraphrases converge before scoring. Keep phrases specific:
# a concept that fires on everything discriminates nothing.
CONCEPTS = {
    "broken-access-control": (
        "idor", "bola", "broken access", "object level authorization",
        "object-level authorization", "missing authorization",
        "authorization bypass", "access control", "cross-account",
        "cross account", "other user", "victim record", "tenant isolation",
        "horizontal privilege", "vertical privilege"),
    "auth-bypass": (
        "auth bypass", "authentication bypass", "login bypass",
        "session fixation", "token forgery", "jwt", "oauth",
        "account takeover",
        "credential stuffing", "brute force"),
    "account-recovery": (
        "password reset", "magic link", "account recovery",
        "reset token", "recovery link"),
    "xss": (
        "xss", "cross site scripting", "cross-site scripting",
        "stored script", "reflected script", "dom clobbering",
        "unescaped html", "script injection"),
    "ssrf": (
        "ssrf", "server side request forgery",
        "server-side request forgery", "metadata endpoint",
        "internal fetch", "webhook fetch", "url fetch"),
    "rce": (
        "rce", "remote code execution", "command injection",
        "code execution", "deserialization", "ssti",
        "template injection", "file upload", "xxe"),
    "sqli": (
        "sqli", "sql injection", "union select", "blind sql"),
    "race-condition": (
        "race condition", "double spend", "double-spend",
        "toctou", "concurrent redeem", "coupon reuse",
        "limit bypass", "single packet"),
    "payment-logic": (
        "payment logic", "price manipulation", "negative amount",
        "coupon", "discount abuse", "refund abuse", "balance credit",
        "checkout tamper", "currency confusion"),
    "reentrancy": (
        "reentrancy", "re-entrancy", "read-only reentrancy",
        "callback withdraw", "external call before", "re-enters",
        "reenter", "stale accounting", "checks effects"),
    "oracle-manipulation": (
        "oracle manipulation", "price feed", "twap", "spot price",
        "stale price", "liquidation price", "flash loan price"),
    "share-accounting": (
        "share inflation", "vault shares", "exchange rate",
        "accounting desync", "rounding", "donation attack",
        "first depositor", "totalassets", "solvency"),
    "signature-replay": (
        "signature replay", "permit replay", "nonce reuse",
        "eip-712", "domain separator", "ecrecover", "meta-transaction"),
    "contract-access-control": (
        "onlyowner", "initializer", "proxy admin", "upgrade",
        "unprotected mint", "admin function", "timelock bypass"),
    "bridge-message": (
        "bridge", "cross-chain message", "message replay",
        "forged message", "withdrawal proof", "merkle proof"),
    "secret-exposure": (
        "secret exposure", "api key leak", "credential leak",
        "exposed env", "source leak", "private key leak",
        "token leak"),
    "captcha-abuse": (
        "captcha bypass", "captcha replay", "rate limit bypass",
        "otp bypass", "otp brute"),
    "graphql-abuse": (
        "graphql", "introspection", "batching attack",
        "field suggestion", "clairvoyance"),
    "mobile-trust": (
        "firebase", "firestore", "mobile backend", "deep link",
        "webview bridge", "certificate pinning", "root detection"),
    "supply-chain": (
        "supply chain", "dependency confusion", "ci/cd",
        "github actions", "build artifact", "oidc trust",
        "package takeover"),
    "ai-agent-abuse": (
        "prompt injection", "tool call hijack", "mcp",
        "indirect prompt", "agent permission", "rag poisoning"),
}


def _stem(token):
    """Crude suffix strip so reads/reading/read converge."""
    for suffix in ("ing", "edly", "edly", "ed", "es", "s"):
        if len(token) > len(suffix) + 3 and token.endswith(suffix):
            return token[: -len(suffix)]
    return token


def tokenize(text):
    tokens = []
    for raw in TOKEN.findall(str(text).lower()):
        parts = [p for p in re.split(r"[-_]", raw) if len(p) > 1]
        for part in parts:
            if part not in STOPWORDS:
                tokens.append(_stem(part))
        if len(parts) > 1 and raw not in STOPWORDS:
            tokens.append(raw)
    return tokens


def concepts_of(text):
    """Root-cause concepts present in text, as a Counter."""
    lowered = " " + re.sub(r"[^a-z0-9]+", " ", str(text).lower()) + " "
    tokens = set(tokenize(text))
    found = Counter()
    for concept, phrases in CONCEPTS.items():
        for phrase in phrases:
            normalized = " " + re.sub(r"[^a-z0-9]+", " ", phrase) + " "
            if normalized in lowered or (
                    " " not in phrase.strip() and _stem(phrase) in tokens):
                found[concept] += 1
    return found


def trigrams(text):
    cleaned = re.sub(r"[^a-z0-9 ]+", " ", str(text).lower())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return [cleaned[i:i + 3] for i in range(len(cleaned) - 2)]


def load_index_docs(path=DEFAULT_INDEX):
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    docs = []
    for entry in entries:
        text = " ".join([
            str(entry.get("name", "")).replace("-", " "),
            str(entry.get("name", "")),
            str(entry.get("group", "")).replace("-", " "),
            " ".join(entry.get("keywords") or []),
            str(entry.get("description", "")),
        ])
        docs.append({"id": str(entry.get("path") or entry.get("name")),
                     "title": str(entry.get("name", "")),
                     "source": "dupe-index", "text": text})
    return docs


def load_skill_docs(root=DEFAULT_SKILLS):
    docs = []
    root = Path(root)
    if not root.is_dir():
        return docs
    for file in sorted(root.rglob("SKILL.md")):
        docs.append({
            "id": str(file.relative_to(REPO)),
            "title": file.parent.name,
            "source": "skill-full-text",
            "text": file.read_text(encoding="utf-8", errors="replace"),
        })
    return docs


def load_corpus_docs(path):
    """Local skill/report pointers: file, JSON list, or directory."""
    path = Path(path)
    docs = []
    if path.is_dir():
        files = sorted(p for p in path.rglob("*")
                       if p.suffix.lower() in (".md", ".txt")
                       and p.is_file())
        for file in files:
            docs.append({"id": str(file), "title": file.stem,
                         "source": "corpus",
                         "text": file.read_text(encoding="utf-8",
                                                 errors="replace")})
        return docs
    if not path.is_file():
        raise ValueError(f"corpus path not found: {path}")
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data = data.get("findings") or data.get("reports") or [data]
        for i, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            text = " ".join(str(item.get(k, "")) for k in
                            ("title", "name", "class", "impact",
                             "description", "summary", "text", "notes"))
            docs.append({"id": str(item.get("id") or item.get("title")
                                   or f"{path}#{i + 1}"),
                         "title": str(item.get("title")
                                      or item.get("name") or ""),
                         "source": "corpus", "text": text})
        return docs
    return [{"id": str(path), "title": path.stem, "source": "corpus",
             "text": path.read_text(encoding="utf-8", errors="replace")}]


class _Tfidf:
    def __init__(self, token_lists):
        df = Counter()
        for tokens in token_lists:
            df.update(set(tokens))
        total = max(len(token_lists), 1)
        self.idf = {term: math.log((total + 1) / (count + 1)) + 1.0
                    for term, count in df.items()}
        self.vectors = [self.vector(tokens) for tokens in token_lists]

    def vector(self, tokens):
        counts = Counter(t for t in tokens if t in self.idf)
        vector = {term: (1.0 + math.log(count)) * self.idf[term]
                  for term, count in counts.items()}
        norm = math.sqrt(sum(v * v for v in vector.values()))
        if norm:
            vector = {term: v / norm for term, v in vector.items()}
        return vector


def _cosine(a, b):
    if len(a) > len(b):
        a, b = b, a
    return sum(w * b.get(t, 0.0) for t, w in a.items())


def _counter_cosine(a, b):
    if not a or not b:
        return 0.0
    dot = sum(a[k] * b.get(k, 0) for k in a)
    norm = math.sqrt(sum(v * v for v in a.values())) * \
        math.sqrt(sum(v * v for v in b.values()))
    return dot / norm if norm else 0.0


WEIGHTS = {"word": 0.50, "concept": 0.35, "trigram": 0.15}


class SemanticIndex:
    """Blended word + concept + trigram index over local docs."""

    def __init__(self, docs):
        self.docs = docs
        token_lists = [tokenize(d["text"]) for d in docs]
        self.word = _Tfidf(token_lists)
        # Trigram/concept passes cap per-doc text: full bodies run
        # tens of KB and the head carries the root-cause vocabulary.
        # Word TF-IDF still reads the whole body.
        self.trigram = _Tfidf([trigrams(d["text"][:6000])
                               for d in docs])
        self.concepts = [concepts_of(d["text"][:20000]) for d in docs]
        self.doc_tokens = [set(tokens) for tokens in token_lists]

    def query(self, text, top=5):
        word_q = self.word.vector(tokenize(text))
        tri_q = self.trigram.vector(trigrams(text))
        concept_q = concepts_of(text)
        query_tokens = set(tokenize(text))
        scored = []
        for i, _doc in enumerate(self.docs):
            word_score = _cosine(word_q, self.word.vectors[i])
            tri_score = _cosine(tri_q, self.trigram.vectors[i])
            concept_score = _counter_cosine(concept_q, self.concepts[i])
            score = (WEIGHTS["word"] * word_score
                     + WEIGHTS["concept"] * concept_score
                     + WEIGHTS["trigram"] * tri_score)
            scored.append((round(score, 4), i, word_score,
                           concept_score, tri_score))
        scored.sort(key=lambda item: (-item[0], self.docs[item[1]]["id"]))
        neighbours = []
        for score, i, word_score, concept_score, tri_score in scored[:top]:
            doc = self.docs[i]
            shared_concepts = sorted(
                set(concept_q) & set(self.concepts[i]))
            shared_terms = sorted(
                (query_tokens & self.doc_tokens[i]),
                key=lambda t: -self.word.idf.get(t, 0))[:6]
            if shared_concepts:
                reason = ("same root-cause concept: "
                          + ", ".join(shared_concepts))
            elif shared_terms:
                reason = "shared terms: " + ", ".join(shared_terms)
            else:
                reason = "weak surface overlap only"
            neighbours.append({
                "score": score, "id": doc["id"], "title": doc["title"],
                "source": doc["source"],
                "components": {
                    "word": round(word_score, 4),
                    "concept": round(concept_score, 4),
                    "trigram": round(tri_score, 4),
                },
                "meta": doc.get("meta", {}),
                "shared_concepts": shared_concepts,
                "shared_terms": shared_terms,
                "reason": reason,
            })
        return neighbours


# Backwards-compatible name for older imports.
TfidfIndex = SemanticIndex


def verdict_band(score):
    if score >= 0.55:
        return "likely-dupe"
    if score >= 0.35:
        return "possible-dupe"
    if score >= 0.18:
        return "weak-overlap"
    return "likely-novel"


_DEFAULT_INDEX = None


def default_docs(full_text=True, index_path=DEFAULT_INDEX):
    docs = load_index_docs(index_path)
    if full_text:
        docs.extend(load_skill_docs())
    return docs


def default_index(full_text=True):
    """Process-cached default index; hypothesis ranking queries it
    per surface item and must not reload the corpus each time."""
    global _DEFAULT_INDEX
    if _DEFAULT_INDEX is None or _DEFAULT_INDEX[0] != full_text:
        _DEFAULT_INDEX = (full_text, SemanticIndex(default_docs(full_text)))
    return _DEFAULT_INDEX[1]


def predict(query_text, docs=None, top=5, index=None):
    if index is None:
        index = SemanticIndex(docs if docs is not None
                              else default_docs())
    neighbours = index.query(query_text, top=top)
    top_score = neighbours[0]["score"] if neighbours else 0.0
    return {"query": query_text, "corpus_size": len(index.docs),
            "top_score": top_score, "band": verdict_band(top_score),
            "neighbours": neighbours}



# ------------------------------------------------------------- Bitsec
# Opt-in neighbour search over the Dickson Wu Web3 audit corpus
# (Bitsec-AI fork reviewed; data pinned at v1.3.0). The dataset is
# never committed: machine/fetch_bitsec_corpus.py downloads it into
# a gitignored cache and verifies checksums. Derived metadata is
# CC BY 4.0 (attribution: Dickson Wu); finding titles and text stay
# the publishers' copyright, so neighbours are shown locally to the
# hunter and never written into this repo. This is a separate index
# from the dupe-index/skills corpus on purpose: mixing 175k audit
# findings into the default index would drown the skill neighbours
# and slow every hypothesis query.
BITSEC_CACHE = HERE / ".cache" / "bitsec"


def _bitsec_rows(cache):
    path = Path(cache) / "findings.csv.gz"
    if not path.is_file():
        raise ValueError(
            f"bitsec cache missing at {path}; run "
            "machine/fetch_bitsec_corpus.py first")
    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        yield from csv.DictReader(fh)


def _bitsec_joins(cache):
    cache = Path(cache)
    projects, urls, firms = {}, {}, {}
    eng = cache / "engagements.csv"
    if eng.is_file():
        with open(eng, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                projects[row["engagement_id"]] = row.get("project", "")
    rep = cache / "reports.csv"
    if rep.is_file():
        with open(rep, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                urls[row["report_id"]] = row.get("url", "")
    frm = cache / "firms.csv"
    if frm.is_file():
        with open(frm, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                firms[row["firm_id"]] = row.get("name", row["firm_id"])
    return projects, urls, firms


def _bitsec_doc(row, projects, urls, firms):
    text = " ".join([
        row.get("title", ""), row.get("title", ""),
        (row.get("vuln_leaf") or "").replace("-", " "),
        (row.get("vuln_group") or "").replace("-", " "),
        (row.get("body_text") or "")[:300],
    ])
    return {
        "id": row.get("finding_uid", ""),
        "title": row.get("title", ""),
        "source": "bitsec-corpus",
        "text": text,
        "meta": {
            "firm": firms.get(row.get("firm_id", ""),
                              row.get("firm_id", "")),
            "firm_id": row.get("firm_id", ""),
            "severity": row.get("severity", ""),
            "project": projects.get(row.get("engagement_id", ""), ""),
            "url": urls.get(row.get("report_id", ""), ""),
            "vuln_leaf": row.get("vuln_leaf", ""),
            "vuln_group": row.get("vuln_group", ""),
        },
    }


def load_bitsec_docs(query_text, cache=BITSEC_CACHE, cap=2000):
    """Prefilter the corpus before indexing: stream every finding,
    keep rows whose title or vulnerability leaf shares a query term,
    rank by overlap, dedupe repeated occurrences of the same finding
    (same firm, title and leaf), and cap the index. Indexing all
    175k findings per query would be slow and mostly noise. The
    prefilter is deliberately cheap substring work; the blended
    word/concept/trigram scoring runs on the capped set only."""
    query_tokens = set(tokenize(query_text))
    scored = []
    seen = set()
    for row in _bitsec_rows(cache):
        leaf_text = " ".join([
            row.get("title", ""),
            (row.get("vuln_leaf") or "").replace("-", " "),
            (row.get("vuln_group") or "").replace("-", " ")])
        words = {_stem(w) for w in TOKEN.findall(leaf_text.lower())}
        overlap = len(query_tokens & words)
        if not overlap:
            continue
        key = (row.get("firm_id", ""), row.get("title", "").lower(),
               row.get("vuln_leaf", ""))
        if key in seen:
            continue
        seen.add(key)
        scored.append((overlap, row.get("finding_uid", ""), row))
    scored.sort(key=lambda item: (-item[0], item[1]))
    projects, urls, firms = _bitsec_joins(cache)
    return [_bitsec_doc(row, projects, urls, firms)
            for _score, _uid, row in scored[:cap]]


def bitsec_predict(query_text, cache=BITSEC_CACHE, top=5, cap=2000):
    docs = load_bitsec_docs(query_text, cache=cache, cap=cap)
    if not docs:
        return {"query": query_text, "corpus_size": 0, "top_score": 0.0,
                "band": verdict_band(0.0), "neighbours": [],
                "source": "bitsec-corpus"}
    result = predict(query_text, docs=docs, top=top)
    result["source"] = "bitsec-corpus"
    result["prefilter_cap"] = cap
    return result


def bitsec_lofo_eval(cache=BITSEC_CACHE, pool_size=12000,
                     max_queries=150):
    """Leave-one-firm-out retrieval check on foreign data.

    A deterministic pool is sampled from the corpus (sha256 of the
    finding uid, so the sample is stable across runs). Each sampled
    query is a real finding title; neighbours from the same firm and
    the query itself are excluded, and a hit means at least one of
    the top 5 neighbours from other firms carries the same
    vuln_leaf. This measures whether the neighbour search finds the
    same bug class in another firm's reports. It does not measure
    duplicate judgement, which still needs a human diffing root
    causes."""
    projects, urls, firms = _bitsec_joins(cache)
    pool = []
    for row in _bitsec_rows(cache):
        if not row.get("title") or not row.get("vuln_leaf"):
            continue
        rank = int(hashlib.sha256(
            row["finding_uid"].encode("utf-8")).hexdigest(), 16)
        pool.append((rank, row))
    pool.sort(key=lambda item: item[0])
    docs = [_bitsec_doc(row, projects, urls, firms)
            for _rank, row in pool[:pool_size]]
    index = SemanticIndex(docs)
    queries = docs[::max(1, len(docs) // max_queries)][:max_queries]
    hits = 0
    per_leaf = {}
    for doc in queries:
        neighbours = index.query(doc["title"], top=60)
        foreign = [n for n in neighbours
                   if n["id"] != doc["id"]
                   and n["meta"].get("firm_id") != doc["meta"]["firm_id"]]
        hit = any(n["meta"].get("vuln_leaf") == doc["meta"]["vuln_leaf"]
                  for n in foreign[:5])
        hits += hit
        bucket = per_leaf.setdefault(
            doc["meta"]["vuln_leaf"], {"queries": 0, "hits": 0})
        bucket["queries"] += 1
        bucket["hits"] += hit
    total = len(queries)
    return {
        "pool": len(docs), "queries": total, "hits_at_5": hits,
        "recall_at_5": round(hits / total, 4) if total else 0.0,
        "firms_in_pool": len({d["meta"]["firm_id"] for d in docs}),
        "leaves_queried": len(per_leaf),
    }


# Labeled paraphrase pairs: (known, candidate, is_dupe). Dupes are
# rephrased so word overlap alone under-scores them; non-dupes share
# vocabulary but break a different invariant.
LABELED_PAIRS = [
    ("IDOR on invoice API: attacker changes object id and reads "
     "victim invoice, missing authorization check",
     "Broken object level authorization lets a low-privilege account "
     "fetch another tenant's billing record by guessing its id", True),
    ("Stored XSS in admin comment moderation, unescaped html rendered",
     "Cross site scripting persists in the moderation queue and "
     "executes in the admin browser", True),
    ("SSRF in webhook fetch reaches cloud metadata endpoint",
     "Server side request forgery through the webhook URL tester "
     "hits internal metadata service", True),
    ("Vault share inflation: first depositor donates to inflate "
     "exchange rate, victim mints zero shares",
     "Donation attack on share accounting desyncs totalAssets so "
     "the next deposit rounds to nothing", True),
    ("Race condition coupon redeem double spend with concurrent "
     "requests",
     "Single packet burst reuses a discount code past its limit, "
     "a concurrency limit bypass", True),
    ("JWT alg none token forgery authentication bypass",
     "Forged session token accepted because signature verification "
     "is skipped, login bypass", True),
    ("Reentrancy withdraw external call before balance update drains "
     "vault",
     "Callback re-enters withdraw while accounting is stale and "
     "extracts funds repeatedly", True),
    ("Oracle spot price manipulation with flash loan moves "
     "liquidation price",
     "Same-block price feed distortion via flash loan triggers "
     "unfair liquidations", True),
    ("Signature replay permit nonce not consumed across chains",
     "EIP-712 permit can be replayed because domain separator omits "
     "chain id and nonce reuse is allowed", True),
    ("GraphQL introspection disabled but field suggestion "
     "clairvoyance reconstructs schema, batching attack",
     "GraphQL schema recovered through suggestion errors despite "
     "introspection off, queries batched to bypass limits", True),
    ("IDOR on invoice API: attacker changes object id and reads "
     "victim invoice",
     "Invoice PDF export renders attacker-controlled filename into "
     "stored XSS in admin panel", False),
    ("Vault share inflation donation attack exchange rate rounding",
     "Vault admin key can pause deposits and upgrade proxy "
     "implementation without timelock", False),
    ("SSRF webhook fetch internal metadata endpoint",
     "Webhook signing secret leaked in public source, token leak "
     "allows forged callbacks", False),
    ("Race condition coupon double spend concurrent redeem",
     "Coupon code enumeration through missing rate limit and "
     "captcha bypass on redeem endpoint", False),
    ("JWT token forgery authentication bypass account takeover",
     "Password reset magic link never expires and can be reused "
     "after account recovery", False),
    ("Stored XSS comment moderation unescaped html",
     "Comment moderation queue IDOR lets moderator read other "
     "tenant private notes", False),
    ("Oracle spot price manipulation flash loan liquidation",
     "Liquidation keeper can be front-run because reward auction "
     "has no deadline, a race condition", False),
    ("Reentrancy withdraw callback drains vault",
     "Withdraw function missing onlyOwner check lets anyone call "
     "admin sweep", False),
    ("GraphQL introspection batching field suggestion",
     "REST API object id enumeration broken access control on "
     "user profile endpoint", False),
    ("Signature replay permit nonce domain separator",
     "Permit front-running griefing: attacker submits victim permit "
     "first so the intended transaction reverts", False),
]


def evaluate(pairs=LABELED_PAIRS, threshold=0.35):
    """Pairwise eval with corpus context: IDF comes from all known
    texts, but each candidate is scored against its own labeled
    known twin. Retrieval-against-everything would mislabel
    non-dupe candidates that describe a different known bug.
    Single-doc scoring would inflate trigram/IDF instead."""
    docs = [{"id": f"known-{i}", "title": f"known-{i}",
             "source": "eval", "text": known}
            for i, (known, _cand, _is_dupe) in enumerate(pairs)]
    index = SemanticIndex(docs)
    tp = fp = fn = tn = 0
    rows = []
    for i, (_known, candidate, is_dupe) in enumerate(pairs):
        neighbours = index.query(candidate, top=len(docs))
        twin = next(n for n in neighbours if n["id"] == f"known-{i}")
        predicted = twin["score"] >= threshold
        if predicted and is_dupe:
            tp += 1
        elif predicted and not is_dupe:
            fp += 1
        elif not predicted and is_dupe:
            fn += 1
        else:
            tn += 1
        rows.append({"score": twin["score"], "is_dupe": is_dupe,
                     "predicted": predicted})
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": threshold, "pairs": len(pairs),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4), "rows": rows}


def cmd_eval():
    result = evaluate()
    print(f"labeled pairs: {result['pairs']} "
          f"(author-written paraphrases, regression floor only)")
    print(f"threshold {result['threshold']}: "
          f"tp={result['tp']} fp={result['fp']} "
          f"fn={result['fn']} tn={result['tn']}")
    print(f"precision {result['precision']}  recall {result['recall']}")
    return 0


def cmd_self_test():
    docs = [
        {"id": "known-xss", "title": "stored xss admin",
         "source": "test",
         "text": "stored cross site scripting comment field "
                 "moderation admin panel renders unescaped html"},
        {"id": "known-ssrf", "title": "ssrf webhook",
         "source": "test",
         "text": "server side request forgery webhook fetch url "
                 "internal metadata endpoint"},
        {"id": "known-idor", "title": "idor invoice",
         "source": "test",
         "text": "idor invoice object id missing authorization "
                 "attacker reads victim record"},
    ]
    similar = predict("stored xss comment renders unescaped in the "
                      "admin moderation panel", docs=docs)
    paraphrase = predict(
        "broken object level authorization lets one tenant fetch "
        "another tenant billing record", docs=docs)
    unique = predict("quantum lattice signature nonce bias in "
                     "threshold signing ceremony", docs=docs)
    evaluation = evaluate()
    cases = [
        ("similar query scores high and finds its neighbour",
         similar["top_score"] >= 0.35
         and similar["neighbours"][0]["id"] == "known-xss"),
        ("paraphrase finds root-cause neighbour via concepts",
         paraphrase["neighbours"][0]["id"] == "known-idor"
         and "broken-access-control"
         in paraphrase["neighbours"][0]["shared_concepts"]),
        ("unique query scores low",
         unique["top_score"] < 0.18
         and unique["band"] == "likely-novel"),
        ("ranking is deterministic",
         predict("stored xss comment admin", docs=docs)["neighbours"]
         == predict("stored xss comment admin", docs=docs)["neighbours"]),
        (f"labeled eval precision/recall floor "
         f"({evaluation['precision']}/{evaluation['recall']})",
         evaluation["precision"] >= 0.7
         and evaluation["recall"] >= 0.7),
    ]
    if DEFAULT_INDEX.is_file():
        index = default_index()
        echo = predict("stored xss admin comment moderation",
                       index=index, top=3)
        gibberish = predict("zzqx wobblefratz quuxinator splines",
                            index=index, top=3)
        cases.append((
            f"default corpus ({len(index.docs)} docs incl. full text): "
            "xss probe finds an xss neighbour",
            "xss" in echo["neighbours"][0]["id"].lower()
            or "xss" in echo["neighbours"][0]["shared_concepts"]))
        cases.append(("default corpus: gibberish stays novel",
                      gibberish["band"] == "likely-novel"))
        print(f"  corpus {len(index.docs)} docs, xss probe top="
              f"{echo['top_score']} ({echo['band']}) "
              f"{echo['neighbours'][0]['id']}, gibberish top="
              f"{gibberish['top_score']} ({gibberish['band']})")
    print(f"  similar top={similar['top_score']} ({similar['band']}), "
          f"paraphrase top={paraphrase['top_score']} "
          f"({paraphrase['band']}), unique top={unique['top_score']} "
          f"({unique['band']})")
    failures = 0
    for label, ok in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Local semantic dupe prediction over the dupe "
                    "index, repo skill full text, and optional local "
                    "pointers. Offline, deterministic.")
    parser.add_argument("query", nargs="*",
                        help="candidate title/description text, or "
                             "self-test / eval")
    parser.add_argument("--query-file",
                        help="read the query text from a local file")
    parser.add_argument("--index", default=str(DEFAULT_INDEX),
                        help="dupe-index JSON (default: repo index)")
    parser.add_argument("--corpus", action="append", default=[],
                        help="extra local skill/report pointer path; "
                             "repeatable")
    parser.add_argument("--no-full-text", action="store_true",
                        help="skip repo skill full text, index only")
    parser.add_argument("--top", type=int, default=5)
    parser.add_argument("--bitsec", action="store_true",
                        help="search the Bitsec audit corpus instead "
                             "(separate index, opt-in; fetch it first "
                             "with machine/fetch_bitsec_corpus.py)")
    parser.add_argument("--bitsec-cache", default=str(BITSEC_CACHE),
                        help="bitsec cache directory")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.query == ["self-test"] and not args.query_file:
        return cmd_self_test()
    if args.query == ["eval"] and not args.query_file:
        return cmd_eval()
    if args.query == ["bitsec-eval"] and not args.query_file:
        try:
            result = bitsec_lofo_eval(cache=args.bitsec_cache)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print("bitsec leave-one-firm-out: "
              f"pool={result['pool']} firms={result['firms_in_pool']} "
              f"queries={result['queries']} "
              f"leaves={result['leaves_queried']}")
        print(f"recall@5 (same vuln_leaf, other firm) = "
              f"{result['recall_at_5']} "
              f"({result['hits_at_5']}/{result['queries']})")
        return 0
    try:
        query_text = Path(args.query_file).read_text(
            encoding="utf-8") if args.query_file else " ".join(args.query)
        if not query_text.strip():
            raise ValueError("empty query; pass text or --query-file")
        if args.bitsec:
            result = bitsec_predict(query_text,
                                    cache=args.bitsec_cache,
                                    top=max(1, args.top))
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"bitsec band: {result['band']} (top score "
                      f"{result['top_score']}, prefiltered corpus "
                      f"{result['corpus_size']})")
                for neighbour in result["neighbours"]:
                    meta = neighbour.get("meta", {})
                    print(f"  {neighbour['score']:.4f}  "
                          f"{neighbour['title']}")
                    print(f"         {meta.get('firm', '')} | "
                          f"{meta.get('severity', '')} | "
                          f"{meta.get('project', '')} | "
                          f"{meta.get('vuln_leaf', '')}")
                    print(f"         {meta.get('url', '')}")
                    print(f"         {neighbour['reason']}")
            return 0
        docs = load_index_docs(args.index)
        if not args.no_full_text:
            docs.extend(load_skill_docs())
        for corpus_path in args.corpus:
            docs.extend(load_corpus_docs(corpus_path))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = predict(query_text, docs=docs, top=max(1, args.top))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"band: {result['band']} (top score "
              f"{result['top_score']}, corpus {result['corpus_size']})")
        for neighbour in result["neighbours"]:
            print(f"  {neighbour['score']:.4f}  {neighbour['id']}"
                  + (f"  [{neighbour['title']}]"
                     if neighbour["title"] else "")
                  + f"\n         {neighbour['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
