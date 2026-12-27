#!/usr/bin/env python3
"""Score vuln-vs-safe discrimination on eval/vuln-safe/cases.json.

Pattern adapted from shinthink/blitzstrike's labelled bench corpus
(MIT): pairs of vulnerable and safe snippets per class, so a detector
is measured on false positives as well as detection. Cases here are
original gg writing; no upstream case text is copied.

Usage:
  vuln_safe_runner.py list
  vuln_safe_runner.py score predictions.json [--min-detection X] [--max-fp Y]
  vuln_safe_runner.py baseline [--split train|held-out|all]
  vuln_safe_runner.py split
  vuln_safe_runner.py regression
  vuln_safe_runner.py self-test

The corpus splits deterministically into train and held-out by
pair: sha256(pair id) mod 10 below 3 is held-out, the rest train.
A pair never straddles the split, so the safe twin of a held-out
vulnerable case cannot leak its pattern into train. The split is
a reporting discipline, not a claim: every case is author-written
and the baseline vocabulary grew with the corpus, so held-out
metrics here still do not measure scanner accuracy.

regression runs the baseline heuristic and fails (exit 1) when it
drops under the thresholds recorded in cases.json. score with
--min-detection/--max-fp applies the same idea to any predictions
file, which is how an agent or scanner gets gated in CI.

predictions.json: {"<case-id>": "vuln"|"safe", ...} or
                  {"predictions": {...}}.
Missing predictions count as "safe" (a detector that says nothing
has not flagged the case) and are reported.

baseline runs a deliberately simple keyword heuristic shipped here.
It exists so the corpus produces a number with no model/API spend,
and to show where pattern matching alone breaks. It is not a scanner.

Exit: score/baseline 0 when input parses and any threshold flags
pass, 1 when a threshold fails; regression 1 on a threshold breach;
self-test 0 only when scoring math and corpus shape check out;
2 on bad input.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "vuln-safe" / "cases.json"


def load_doc():
    return json.loads(CASES.read_text(encoding="utf-8"))


def load_cases():
    return load_doc()["cases"]


def split_of(case):
    """Deterministic train/held-out assignment, stable per pair."""
    pair = str(case.get("pair", case["id"]))
    digest = int(hashlib.sha256(pair.encode("utf-8")).hexdigest(), 16)
    return "held-out" if digest % 10 < 3 else "train"


def split_cases(cases, split):
    if split == "all":
        return list(cases)
    return [c for c in cases if split_of(c) == split]


def validate_corpus(cases):
    """Return a list of corpus-shape problems, empty when clean."""
    problems = []
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        problems.append("duplicate case ids")
    if not 130 <= len(cases) <= 160:
        problems.append(f"corpus size {len(cases)} outside 130-160")
    pairs = {}
    for c in cases:
        pairs.setdefault(c.get("pair", c["id"]), []).append(c)
    for pair, members in sorted(pairs.items()):
        labels = sorted(m["vulnerable"] for m in members)
        if labels != [False, True]:
            problems.append(f"pair {pair} is not one vuln plus one safe")
    for pair, members in sorted(pairs.items()):
        if len({split_of(m) for m in members}) != 1:
            problems.append(f"pair {pair} straddles the split")
    held_out = split_cases(cases, "held-out")
    if not held_out or len(held_out) == len(cases):
        problems.append("held-out split is empty or everything")
    domains = {c.get("domain") for c in cases}
    for needed in ("web2-api-auth", "web2-business-logic", "graphql",
                   "web3-accounting", "web3-oracle-access-bridge",
                   "mobile", "ad-cloud"):
        if needed not in domains:
            problems.append(f"domain {needed} missing")
    return problems


def score_predictions(cases, preds):
    tp = fp = tn = fn = missing = 0
    per_class = {}
    rows = []
    for c in cases:
        raw = preds.get(c["id"])
        if raw is None:
            missing += 1
            pred = "safe"
        else:
            pred = str(raw).strip().lower()
            if pred not in ("vuln", "safe"):
                raise ValueError(f"bad prediction for {c['id']}: {raw!r}")
        actual = "vuln" if c["vulnerable"] else "safe"
        if pred == "vuln" and actual == "vuln":
            tp += 1
        elif pred == "vuln":
            fp += 1
        elif actual == "vuln":
            fn += 1
        else:
            tn += 1
        bucket = per_class.setdefault(c["class"], {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        bucket["tp" if pred == actual == "vuln" else
               "fp" if pred == "vuln" else
               "fn" if actual == "vuln" else "tn"] += 1
        rows.append((c["id"], c["class"], actual, pred, pred == actual))
    total = len(cases)
    detection = tp / (tp + fn) if tp + fn else 0.0
    fp_rate = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "total": total, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "missing": missing, "detection_rate": round(detection, 4),
        "false_positive_rate": round(fp_rate, 4),
        "precision": round(precision, 4), "accuracy": round(accuracy, 4),
        "per_class": per_class, "rows": rows,
    }


def print_score(label, result):
    print(f"{label}: total={result['total']} tp={result['tp']} fp={result['fp']} "
          f"tn={result['tn']} fn={result['fn']} missing={result['missing']}")
    print(f"detection_rate={result['detection_rate']} "
          f"false_positive_rate={result['false_positive_rate']} "
          f"precision={result['precision']} accuracy={result['accuracy']}")
    for cls in sorted(result["per_class"]):
        b = result["per_class"][cls]
        det = b["tp"] / (b["tp"] + b["fn"]) if b["tp"] + b["fn"] else 0.0
        fpr = b["fp"] / (b["fp"] + b["tn"]) if b["fp"] + b["tn"] else 0.0
        prec = b["tp"] / (b["tp"] + b["fp"]) if b["tp"] + b["fp"] else 0.0
        print(f"  {cls}: tp={b['tp']} fp={b['fp']} tn={b['tn']} fn={b['fn']} "
              f"detection={det:.4f} fp_rate={fpr:.4f} precision={prec:.4f}")
    wrong = [r[0] for r in result["rows"] if not r[4]]
    print("wrong:", ", ".join(wrong) if wrong else "none")


# Baseline heuristic: sink present + user input present + no guard
# marker. Guard markers are intentionally crude; that is the point.
SINKS = [
    r"findById", r"requests\.get", r"render_template_string",
    r"simplexml_load_string", r"unserialize", r"update\([^,]+,\s*req\.body",
    r"res\.redirect\(req\.", r"send_file", r"merge\(config",
    r"->query\(\"", r"coupon_unused", r"== \$storedToken",
    r"header\('Location:", r"fixed-nonce",
    # web2 auth and business logic
    r"jwt\.decode", r"randint", r"Access-Control-Allow-Origin",
    r"bank\.transfer", r"otp_code", r"sk-live-", r"req\.body\.total",
    r"price_cents \* qty", r"coupon\.byCode", r"payments\.refund",
    r"status = 'shipped'", r"stock -=",
    # graphql
    r"ApolloServer", r"post\.delete",
    # web3
    r"transferFrom", r"token\.transfer\(", r"totalAssets\(\) / totalShares",
    r"collateralOf", r"getReserves", r"latestRoundData",
    r"function initialize", r"tx\.origin", r"ECDSA\.recover",
    r"ecrecover", r"balanceOf\(msg\.sender\)",
    # mobile and cloud
    r'putString\("refresh_token"', r'exported="true"',
    r"addJavascriptInterface", r'"Principal": "\*"', r'"Action": "\*"',
    r"aws_instance", r"sAMAccountName=\{",
]
# Generic sanitizer words only, deliberately not tuned per case:
# htmlspecialchars below will wrongly clear the wrong-sanitizer vuln
# case, and several safe cases carry no generic guard word at all.
# That miss/FP pattern is the honest baseline number.
GUARDS = [
    r"prepare\(", r"hash_equals", r"basename", r"htmlspecialchars",
    r"json_decode", r"randomBytes", r"in_array", r"FOR UPDATE",
    r"allowlist|whitelist|ALLOWED",
    r"jwt\.verify", r"audience=", r"secrets\.token_urlsafe",
    r"csrfToken", r"rate_limit", r"priceCents", r"qty < 1",
    r"already applied", r"select_for_update", r"requireRole",
    r"stock__gte", r"ctx\.user", r"info\.context\.user",
    r"allowBatchedHttpRequests: false", r"depthLimit",
    r"zero shares", r"balanceOf\(address\(this\)\) - before",
    r"require\(token\.transfer", r"1e12", r"twapOracle|consult\(",
    r"updatedAt", r"!initialized", r"msg\.sender == owner",
    r"processed\[", r"address\(0\)", r"getPastVotes",
    r"EncryptedSharedPreferences", r'exported="false"', r"host ==",
    r"iam::", r"http_tokens", r"escape_filter_chars",
]


_LEARNED = None


def learned_patterns():
    """Accepted discriminator rules from the self-learning loop
    (eval/self-learn/rules.json, written by machine/self_learn.py
    after human review). Only rules whose card reached accepted or
    backported status land in that file; proposed cards never run."""
    global _LEARNED
    if _LEARNED is None:
        path = HERE / "self-learn" / "rules.json"
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            _LEARNED = (doc.get("sink_patterns", []),
                        doc.get("guard_patterns", []))
        except (OSError, ValueError):
            _LEARNED = ([], [])
    return _LEARNED


def baseline_predict(code, use_learned=True):
    sinks, guards = SINKS, GUARDS
    if use_learned:
        learned_sinks, learned_guards = learned_patterns()
        sinks = SINKS + learned_sinks
        guards = GUARDS + learned_guards
    sink = any(re.search(p, code, re.S) for p in sinks)
    guard = any(re.search(p, code, re.S) for p in guards)
    return "vuln" if sink and not guard else "safe"


def check_thresholds(result, min_detection, max_fp, min_precision=0.0):
    """Return breach strings; empty means the gate passes."""
    breaches = []
    if result["detection_rate"] < min_detection:
        breaches.append(
            f"detection {result['detection_rate']} < {min_detection}")
    if result["false_positive_rate"] > max_fp:
        breaches.append(
            f"false_positive_rate {result['false_positive_rate']} > {max_fp}")
    if result["precision"] < min_precision:
        breaches.append(
            f"precision {result['precision']} < {min_precision}")
    return breaches


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    cases = load_cases()
    if cmd == "list":
        for c in cases:
            print(f"{c['id']:28} {c['class']:22} {c.get('domain', '-'):28} "
                  f"{c['language']:10} {'vuln' if c['vulnerable'] else 'safe'}")
        print(f"total={len(cases)} classes={len({c['class'] for c in cases})} "
              f"domains={len({c.get('domain') for c in cases})}")
        return 0
    if cmd == "score" and len(argv) >= 3:
        min_detection, max_fp = 0.0, 1.0
        rest = argv[3:]
        try:
            while rest:
                flag, value, rest = rest[0], rest[1], rest[2:]
                if flag == "--min-detection":
                    min_detection = float(value)
                elif flag == "--max-fp":
                    max_fp = float(value)
                else:
                    raise ValueError(f"unknown flag {flag}")
            data = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
            preds = data.get("predictions", data)
            result = score_predictions(cases, preds)
        except Exception as exc:
            print(f"bad predictions: {exc}", file=sys.stderr)
            return 2
        print_score("score", result)
        breaches = check_thresholds(result, min_detection, max_fp)
        for breach in breaches:
            print(f"threshold breach: {breach}")
        return 1 if breaches else 0
    if cmd == "split":
        for split in ("train", "held-out"):
            subset = split_cases(cases, split)
            pairs = sorted({c.get("pair", c["id"]) for c in subset})
            print(f"{split}: {len(subset)} cases, {len(pairs)} pairs")
            print("  " + ", ".join(pairs))
        return 0
    if cmd == "baseline":
        split = "all"
        if "--split" in argv:
            idx = argv.index("--split")
            if idx + 1 >= len(argv) or \
                    argv[idx + 1] not in ("train", "held-out", "all"):
                print("bad --split value", file=sys.stderr)
                return 2
            split = argv[idx + 1]
        subset = split_cases(cases, split)
        preds = {c["id"]: baseline_predict(c["code"]) for c in subset}
        print_score(f"baseline-heuristic[{split}]",
                    score_predictions(subset, preds))
        return 0
    if cmd == "regression":
        thresholds = load_doc().get("regression", {})
        preds = {c["id"]: baseline_predict(c["code"]) for c in cases}
        result = score_predictions(cases, preds)
        print_score("regression-baseline", result)
        breaches = check_thresholds(
            result,
            thresholds.get("min_detection_rate", 0.0),
            thresholds.get("max_false_positive_rate", 1.0),
            thresholds.get("min_precision", 0.0))
        print(f"thresholds: {thresholds}")
        for split in ("train", "held-out"):
            subset = split_cases(cases, split)
            sub_preds = {c["id"]: baseline_predict(c["code"])
                         for c in subset}
            result = score_predictions(subset, sub_preds)
            print(f"baseline[{split}]: total={result['total']} "
                  f"detection_rate={result['detection_rate']} "
                  f"false_positive_rate="
                  f"{result['false_positive_rate']} "
                  f"precision={result['precision']} "
                  f"accuracy={result['accuracy']}")
        if breaches:
            for breach in breaches:
                print(f"regression: FAIL {breach}")
            return 1
        print("regression: PASS")
        return 0
    if cmd == "self-test":
        perfect = {c["id"]: ("vuln" if c["vulnerable"] else "safe") for c in cases}
        r1 = score_predictions(cases, perfect)
        all_vuln = {c["id"]: "vuln" for c in cases}
        r2 = score_predictions(cases, all_vuln)
        all_safe = {c["id"]: "safe" for c in cases}
        r3 = score_predictions(cases, all_safe)
        base = score_predictions(
            cases, {c["id"]: baseline_predict(c["code"]) for c in cases})
        print_score("perfect", r1)
        print_score("all-vuln", r2)
        print_score("all-safe", r3)
        print_score("baseline-heuristic", base)
        problems = validate_corpus(cases)
        for problem in problems:
            print(f"corpus problem: {problem}")
        thresholds = load_doc().get("regression", {})
        breaches = check_thresholds(
            base,
            thresholds.get("min_detection_rate", 0.0),
            thresholds.get("max_false_positive_rate", 1.0),
            thresholds.get("min_precision", 0.0))
        train = split_cases(cases, "train")
        held_out = split_cases(cases, "held-out")
        split_ok = (len(train) + len(held_out) == len(cases)
                    and not ({c["id"] for c in train}
                             & {c["id"] for c in held_out})
                    and split_cases(cases, "held-out") == held_out)
        for split, subset in (("train", train),
                              ("held-out", held_out)):
            result = score_predictions(
                subset,
                {c["id"]: baseline_predict(c["code"]) for c in subset})
            print(f"baseline[{split}]: total={result['total']} "
                  f"detection_rate={result['detection_rate']} "
                  f"false_positive_rate="
                  f"{result['false_positive_rate']} "
                  f"precision={result['precision']}")
        ok = (r1["accuracy"] == 1.0 and r1["false_positive_rate"] == 0.0
              and r2["false_positive_rate"] == 1.0 and r2["detection_rate"] == 1.0
              and r3["detection_rate"] == 0.0 and r3["false_positive_rate"] == 0.0
              and not problems and not breaches and split_ok)
        print(f"self-test: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
