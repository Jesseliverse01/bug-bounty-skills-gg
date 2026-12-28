#!/usr/bin/env python3
"""Blind benchmark pack: 46 held-out vuln-vs-safe cases, anonymized.

The labelled corpus (eval/vuln-safe/cases.json) leaks its answers
through case IDs ending in -vuln / -safe, plus class, pair, domain,
and vulnerable fields. This script builds a pack a model can be
scored on without seeing any of that:

  blind_pack.py build   regenerate pack + answer key from the corpus
  blind_pack.py score predictions.json [--min-detection X] [--max-fp Y]
  blind_pack.py self-test

Pack layout:
  eval/blind-pack/cases.json    46 cases: id, language, code only.
                                IDs are case-001..case-046 in a
                                deterministic shuffled order.
  eval/blind-pack/README.md     protocol and the paste-ready prompt.
  eval/blind-pack-answer-key.json
                                separate from the pack on purpose.
                                Never hand it, or the labelled
                                corpus, to the model being scored.
                                Run the model in a clean directory
                                containing only the pack.

predictions.json: {"case-001": "vuln"|"safe", ...} or
{"predictions": {...}}. Missing predictions count as "safe" and
are reported, matching vuln_safe_runner.py.

Recorded baseline (keyword heuristic, same 46 held-out cases):
detection 0.9565, false positives 0.0435. The corpus is
author-written, so a high score here compares a model against that
baseline on the same field. It is not scanner accuracy on real
targets.

Exit: 0 on pass, 1 on a failed threshold or self-test, 2 on bad
input.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "vuln-safe" / "cases.json"
PACK_DIR = HERE / "blind-pack"
PACK_CASES = PACK_DIR / "cases.json"
ANSWER_KEY = HERE / "blind-pack-answer-key.json"
SHUFFLE_SALT = "blind-pack-v1:"
EXPECTED_CASES = 46
BASELINE = {"detection_rate": 0.9565, "false_positive_rate": 0.0435}
LEAK_FIELDS = ("vulnerable", "pair", "class", "domain")


def split_of(case):
    """Same deterministic split as vuln_safe_runner.py, per pair."""
    pair = str(case.get("pair", case["id"]))
    digest = int(hashlib.sha256(pair.encode("utf-8")).hexdigest(), 16)
    return "held-out" if digest % 10 < 3 else "train"


def held_out_cases(cases=None):
    if cases is None:
        cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    return [c for c in cases if split_of(c) == "held-out"]


def build_pack(cases=None):
    """Return (pack_doc, key_doc). Deterministic for a given corpus."""
    held = held_out_cases(cases)
    held.sort(key=lambda c: hashlib.sha256(
        (SHUFFLE_SALT + c["id"]).encode("utf-8")).hexdigest())
    pack_cases = []
    key = {}
    for i, case in enumerate(held, start=1):
        anon_id = f"case-{i:03d}"
        pack_cases.append({
            "id": anon_id,
            "language": case["language"],
            "code": case["code"],
        })
        key[anon_id] = {
            "label": "vuln" if case["vulnerable"] else "safe",
            "original_id": case["id"],
            "class": case["class"],
        }
    pack_doc = {
        "note": (
            "Blind pack: 46 held-out snippets with "
            "anonymized IDs. Answer vuln or safe per case in "
            "predictions.json. No labels, classes, or pairs in "
            "this file, on purpose."
        ),
        "cases": pack_cases,
    }
    key_doc = {
        "note": (
            "Answer key for eval/blind-pack/. Separate from the "
            "pack on purpose. Never give this file, or "
            "eval/vuln-safe/cases.json, to the model being scored."
        ),
        "baseline": BASELINE,
        "key": key,
    }
    return pack_doc, key_doc


def write_pack():
    pack_doc, key_doc = build_pack()
    PACK_DIR.mkdir(parents=True, exist_ok=True)
    PACK_CASES.write_text(
        json.dumps(pack_doc, indent=1) + "\n", encoding="utf-8")
    ANSWER_KEY.write_text(
        json.dumps(key_doc, indent=1) + "\n", encoding="utf-8")
    return pack_doc, key_doc


def load_predictions(path):
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    preds = doc.get("predictions", doc) if isinstance(doc, dict) else None
    if not isinstance(preds, dict):
        raise ValueError("predictions must be a JSON object")
    return preds


def score_predictions(key, preds):
    tp = fp = tn = fn = missing = 0
    unknown = sorted(set(preds) - set(key))
    if unknown:
        raise ValueError(f"unknown case ids: {', '.join(unknown)}")
    wrong = []
    for anon_id in sorted(key):
        actual = key[anon_id]["label"]
        raw = preds.get(anon_id)
        if raw is None:
            missing += 1
            pred = "safe"
        else:
            pred = str(raw).strip().lower()
            if pred not in ("vuln", "safe"):
                raise ValueError(
                    f"bad prediction for {anon_id}: {raw!r}")
        if pred == "vuln" and actual == "vuln":
            tp += 1
        elif pred == "vuln":
            fp += 1
        elif actual == "vuln":
            fn += 1
        else:
            tn += 1
        if pred != actual:
            wrong.append(anon_id)
    total = len(key)
    detection = tp / (tp + fn) if tp + fn else 0.0
    fp_rate = fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "total": total, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "missing": missing,
        "detection_rate": round(detection, 4),
        "false_positive_rate": round(fp_rate, 4),
        "precision": round(precision, 4),
        "accuracy": round(accuracy, 4),
        "wrong": wrong,
        "beats_baseline": (
            round(detection, 4) > BASELINE["detection_rate"]
            and round(fp_rate, 4) <= BASELINE["false_positive_rate"]),
    }


def pack_problems(pack_doc, key_doc):
    """Leak and shape checks shared by self-test and the test suite."""
    problems = []
    cases = pack_doc.get("cases", [])
    key = key_doc.get("key", {})
    if len(cases) != EXPECTED_CASES:
        problems.append(f"pack has {len(cases)} cases, want 46")
    ids = [c.get("id", "") for c in cases]
    if ids != [f"case-{i:03d}" for i in range(1, len(cases) + 1)]:
        problems.append("pack ids are not case-001.. in order")
    for case in cases:
        for field in LEAK_FIELDS:
            if field in case:
                problems.append(f"{case['id']} leaks field {field}")
        if set(case) != {"id", "language", "code"}:
            problems.append(f"{case['id']} has unexpected fields")
    if set(key) != set(ids):
        problems.append("answer key ids do not match pack ids")
    labels = [v.get("label") for v in key.values()]
    if labels.count("vuln") != 23 or labels.count("safe") != 23:
        problems.append("answer key is not 23 vuln / 23 safe")
    fresh_pack, fresh_key = build_pack()
    if pack_doc != fresh_pack:
        problems.append("pack on disk differs from a fresh build")
    if key_doc != fresh_key:
        problems.append("answer key on disk differs from a fresh build")
    return problems


def cmd_build():
    pack_doc, _ = write_pack()
    print(f"built {PACK_CASES} ({len(pack_doc['cases'])} cases)")
    print(f"built {ANSWER_KEY} (keep away from the scored model)")
    return 0


def cmd_score(argv):
    if not argv:
        print("usage: blind_pack.py score predictions.json "
              "[--min-detection X] [--max-fp Y]", file=sys.stderr)
        return 2
    path, rest = argv[0], argv[1:]
    min_detection = max_fp = None
    i = 0
    while i < len(rest):
        if rest[i] == "--min-detection" and i + 1 < len(rest):
            min_detection = float(rest[i + 1])
            i += 2
        elif rest[i] == "--max-fp" and i + 1 < len(rest):
            max_fp = float(rest[i + 1])
            i += 2
        else:
            print(f"unknown argument: {rest[i]}", file=sys.stderr)
            return 2
    try:
        preds = load_predictions(path)
        key = json.loads(
            ANSWER_KEY.read_text(encoding="utf-8"))["key"]
        result = score_predictions(key, preds)
    except (OSError, ValueError, KeyError) as exc:
        print(f"score failed: {exc}", file=sys.stderr)
        return 2
    print(f"blind-pack: total={result['total']} tp={result['tp']} "
          f"fp={result['fp']} tn={result['tn']} fn={result['fn']} "
          f"missing={result['missing']}")
    print(f"detection_rate={result['detection_rate']} "
          f"false_positive_rate={result['false_positive_rate']} "
          f"precision={result['precision']} "
          f"accuracy={result['accuracy']}")
    print(f"baseline: detection_rate={BASELINE['detection_rate']} "
          f"false_positive_rate={BASELINE['false_positive_rate']} "
          f"beats_baseline={result['beats_baseline']}")
    print("wrong:", ", ".join(result["wrong"]) or "none")
    failed = False
    if (min_detection is not None
            and result["detection_rate"] < min_detection):
        print(f"detection {result['detection_rate']} below "
              f"--min-detection {min_detection}")
        failed = True
    if max_fp is not None and result["false_positive_rate"] > max_fp:
        print(f"false positives {result['false_positive_rate']} "
              f"above --max-fp {max_fp}")
        failed = True
    return 1 if failed else 0


def cmd_self_test():
    pack_doc = json.loads(PACK_CASES.read_text(encoding="utf-8"))
    key_doc = json.loads(ANSWER_KEY.read_text(encoding="utf-8"))
    problems = pack_problems(pack_doc, key_doc)
    key = key_doc["key"]
    perfect = {cid: v["label"] for cid, v in key.items()}
    result = score_predictions(key, perfect)
    if result["accuracy"] != 1.0 or result["missing"] != 0:
        problems.append("perfect predictions do not score 1.0")
    silent = score_predictions(key, {})
    if silent["detection_rate"] != 0.0 or silent["missing"] != 46:
        problems.append("empty predictions do not score as all-safe")
    if problems:
        for problem in problems:
            print(f"self-test FAIL: {problem}")
        return 1
    print("self-test PASS: 46 anonymized cases, no label fields, "
          "key separate, scoring math checks out")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: blind_pack.py build|score|self-test",
              file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    if command == "build":
        return cmd_build()
    if command == "score":
        return cmd_score(rest)
    if command == "self-test":
        return cmd_self_test()
    print(f"unknown command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
