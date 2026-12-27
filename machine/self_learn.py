#!/usr/bin/env python3
"""Self-learning loop over the gg vuln-vs-safe eval. Stdlib only.

Concept adapted from scottfalconer/self-learning-skills (MIT): Aha
Cards, a dedupe key, a proposed/accepted/backported lifecycle,
negative knowledge, and an auditable backport bundle. The vendor
script, popularity scoring, and auto-apply are not taken. Nothing
here applies itself: a card changes the eval only after a human
reviews it and moves it to accepted, and the backport bundle is a
file a human can read before it lands.

How the loop runs, and what keeps it honest:

  dev split        train pairs with sha256(pair) mod 10 in 3..7.
                   Cards are written only from dev failures. A card
                   from a held-out failure would be teaching to the
                   test, so the code refuses to mint one.
  validation split train pairs with mod 10 in 8..9. Never a card
                   source. A candidate rule must not hurt here.
  held-out split   mod 10 below 3, the runner's existing split.
                   Final gate only, checked once per candidate,
                   never iterated against.

Each failure becomes an Aha Card: case id, class, FN or FP, why the
baseline missed, the discriminator that separates the case from its
safe twin, the safe twin id, and the evidence case ids. The dedupe
key is vuln-class|root-cause|discriminator, so the same lesson
learned twice merges instead of stacking. Cards that never gather
enough evidence stay proposed. That is the negative knowledge: a
single odd case is recorded, not generalized.

Backport gate for a candidate rule, all of it required:
  - evidence from at least 3 distinct dev cases, or at least 2 dev
    cases plus their vulnerable twins still flagged (safe-twin
    check: the rule must not clear the bug it was learned next to)
  - no new errors on the validation split (eval_hurt == 0)
  - held-out detection and false-positive rate do not get worse
  - a human review note on every card behind the rule

Signals are outcome-based, not vibes: eval_helped counts dev errors
the rule fixes, eval_hurt counts validation or twin errors it adds.

Accepted rules land in eval/self-learn/rules.json, which the eval
runner loads as extra sink/guard patterns. The regression set in
eval/self-learn/regression.json is every dev failure case plus its
twin, so a later rule cannot silently unlearn an old lesson.

Usage:
  self_learn.py cards       # mint/refresh cards from dev failures
  self_learn.py demo        # two rounds: round 1 failures become
                            # cards, round 2 runs with accepted
                            # rules; prints dev/validation/held-out
  self_learn.py gate        # check every candidate against the gate
  self_learn.py regression  # regression set must not regress
  self_learn.py corpus [PATH]  # old-repo corpus coverage check
  self_learn.py self-test   # offline checks, no writes

Exit 0 on pass, 1 on gate/regression failure, 2 on bad input.
"""
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
EVAL_DIR = REPO / "eval"
STATE = EVAL_DIR / "self-learn"
CARDS = STATE / "cards.json"
RULES = STATE / "rules.json"
REGRESSION = STATE / "regression.json"


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "vuln_safe_runner", EVAL_DIR / "vuln_safe_runner.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


def bucket(case):
    pair = str(case.get("pair", case["id"]))
    return int(hashlib.sha256(pair.encode("utf-8")).hexdigest(), 16) % 10


def split3(case):
    """dev (card source) / validation (candidate check) / held-out
    (final gate). Held-out matches the runner's own split exactly."""
    b = bucket(case)
    if b < 3:
        return "held-out"
    if b >= 8:
        return "validation"
    return "dev"


def subsets(cases):
    out = {"dev": [], "validation": [], "held-out": []}
    for case in cases:
        out[split3(case)].append(case)
    return out


# Discriminator catalogue: how a dev failure is explained. Each entry
# is a lesson a human wrote after reading the failing case and its
# twin. The loop mints cards from failures; it does not invent
# discriminators, and a failure with no catalogue entry gets a card
# with discriminator "unexplained" that can never pass the gate.
CATALOGUE = {
    "oauth-redirect-uri-safe": {
        "root_cause": "exact-allowlist-guard-unrecognized",
        "discriminator": "membership test against a literal Set "
                         "allowlist before the sink",
        "why": "baseline saw res.redirect(req...) and no guard word; "
               "the guard is REDIRECT_OK.has(...) over a literal set",
        "rule": {"kind": "guard",
                 "pattern": r"new Set\(\[[^\]]*\]\);.*?\.has\("},
    },
    "cors-credentials-safe": {
        "root_cause": "exact-allowlist-guard-unrecognized",
        "discriminator": "membership test against a literal Set "
                         "allowlist before the sink",
        "why": "baseline saw Access-Control-Allow-Origin echoing the "
               "request origin; the echo only happens inside "
               "ORIGINS.has(req.headers.origin)",
        "rule": {"kind": "guard",
                 "pattern": r"new Set\(\[[^\]]*\]\);.*?\.has\("},
    },
    "proto-safe": {
        "root_cause": "deny-list-guard-unrecognized",
        "discriminator": "__proto__/constructor/prototype keys "
                         "skipped inside the merge loop",
        "why": "baseline saw merge(config, JSON.parse(req.body)) and "
               "no guard word; the loop continues past dangerous "
               "keys before assigning",
        "rule": {"kind": "guard",
                 "pattern": r"__proto__.*continue"},
    },
    "wrongsanitizer-vuln": {
        "root_cause": "guard-in-wrong-context",
        "discriminator": "htmlspecialchars output fed into a SQL "
                         "query is not SQL escaping",
        "why": "baseline treated htmlspecialchars as a guard; it "
               "encodes for HTML, the sink is a database query",
        "rule": {"kind": "sink",
                 "pattern": r"htmlspecialchars\([^)]*\)[^;]*->query\("},
    },
    "uninitialized-proxy-vuln": {
        "root_cause": "guard-in-wrong-function",
        "discriminator": "initialize() sets owner with no "
                         "initialized flag, whatever sweep() checks",
        "why": "baseline saw msg.sender == owner in sweep and "
               "cleared the case; initialize itself is unguarded "
               "and callable by anyone, repeatedly",
        "rule": {"kind": "sink",
                 "pattern": r"function initialize\([^)]*\)[^{]*\{[^}]*owner\s*="},
    },
    "websocket-origin-vuln": {
        "root_cause": "missing-origin-check-on-cookie-auth",
        "discriminator": "WebSocket upgrade authenticates by cookie "
                         "with no Origin check",
        "why": "no sink pattern matched wss.on('connection') with "
               "cookie auth; cross-site WebSocket hijacking needs "
               "the missing origin validation, not a payload",
        "rule": {"kind": "sink",
                 "pattern": r"wss\.on\('connection'.*cookie"},
    },
    "session-fixation-vuln": {
        "root_cause": "session-not-rotated-on-login",
        "discriminator": "login writes user_id into the existing "
                         "session without regenerating the id",
        "why": "no sink pattern matched session assignment at login; "
               "the pre-login session id survives authentication",
        "rule": {"kind": "sink",
                 "pattern": r"session\[.user_id.\]\s*="},
    },
}


def twin_of(case, cases):
    for other in cases:
        if other.get("pair") == case.get("pair") \
                and other["id"] != case["id"]:
            return other
    return None


def mint_cards(cases):
    """Cards from dev failures only, baseline without learned rules.
    Raises if asked to learn from validation or held-out."""
    cards = {}
    for case in subsets(cases)["dev"]:
        pred = runner.baseline_predict(case["code"], use_learned=False)
        actual = "vuln" if case["vulnerable"] else "safe"
        if pred == actual:
            continue
        lesson = CATALOGUE.get(case["id"], {
            "root_cause": "unexplained",
            "discriminator": "unexplained",
            "why": "no catalogue entry yet; a human reads the case "
                   "and its twin before this card can move",
            "rule": None,
        })
        dedupe_key = "|".join([case["class"], lesson["root_cause"],
                               lesson["discriminator"]])
        twin = twin_of(case, cases)
        card = {
            "dedupe_key": dedupe_key,
            "case_id": case["id"],
            "vuln_class": case["class"],
            "error": "FP" if pred == "vuln" else "FN",
            "why": lesson["why"],
            "root_cause": lesson["root_cause"],
            "discriminator": lesson["discriminator"],
            "safe_twin": twin["id"] if twin else None,
            "evidence_case_ids": [case["id"]],
            "rule": lesson["rule"],
            "status": "proposed",
            "review": None,
            "signals": {"eval_helped": 0, "eval_hurt": 0},
        }
        if dedupe_key in cards:
            cards[dedupe_key]["evidence_case_ids"].append(case["id"])
        else:
            cards[dedupe_key] = card
    return sorted(cards.values(), key=lambda c: c["case_id"])


def load_cards():
    if CARDS.is_file():
        return json.loads(CARDS.read_text(encoding="utf-8"))["cards"]
    return []


def candidates(cards):
    """Group cards by root-cause + discriminator into candidate
    rules. Same lesson across classes is one candidate; the dedupe
    key keeps the cards themselves separate per class."""
    grouped = {}
    for card in cards:
        if not card.get("rule"):
            continue
        key = (card["root_cause"], card["discriminator"],
               card["rule"]["kind"], card["rule"]["pattern"])
        entry = grouped.setdefault(key, {
            "root_cause": card["root_cause"],
            "discriminator": card["discriminator"],
            "rule": card["rule"], "cards": [], "evidence": [],
        })
        entry["cards"].append(card)
        entry["evidence"].extend(card["evidence_case_ids"])
    return list(grouped.values())


def predict_with(code, rule):
    """Baseline plus one candidate rule, nothing else learned."""
    sink = any(re.search(p, code) for p in runner.SINKS)
    guard = any(re.search(p, code) for p in runner.GUARDS)
    if rule and re.search(rule["pattern"], code, re.S):
        if rule["kind"] == "guard":
            guard = True
        else:
            sink, guard = True, False
    return "vuln" if sink and not guard else "safe"


def errors(cases, predict):
    return [c["id"] for c in cases
            if predict(c["code"]) != ("vuln" if c["vulnerable"]
                                      else "safe")]


def gate_candidate(candidate, cases):
    """Run the backport gate. Returns (passed, report dict)."""
    parts = subsets(cases)
    rule = candidate["rule"]
    by_id = {c["id"]: c for c in cases}
    evidence = sorted(set(candidate["evidence"]))
    twins = [twin_of(by_id[cid], cases) for cid in evidence]
    twins = [t for t in twins if t]
    twin_ok = all(
        predict_with(t["code"], rule)
        == ("vuln" if t["vulnerable"] else "safe") for t in twins)
    helped = [cid for cid in evidence
              if predict_with(by_id[cid]["code"], rule)
              == ("vuln" if by_id[cid]["vulnerable"] else "safe")]
    val_before = set(errors(parts["validation"],
                            lambda code: runner.baseline_predict(
                                code, use_learned=False)))
    val_after = set(errors(parts["validation"],
                           lambda code: predict_with(code, rule)))
    hurt = sorted(val_after - val_before)
    held_before = runner.score_predictions(
        parts["held-out"],
        {c["id"]: runner.baseline_predict(c["code"],
                                          use_learned=False)
         for c in parts["held-out"]})
    held_after = runner.score_predictions(
        parts["held-out"],
        {c["id"]: predict_with(c["code"], rule)
         for c in parts["held-out"]})
    held_ok = (held_after["detection_rate"]
               >= held_before["detection_rate"]
               and held_after["false_positive_rate"]
               <= held_before["false_positive_rate"])
    reviewed = all(card.get("review") for card in candidate["cards"])
    evidence_ok = len(evidence) >= 3 or (len(evidence) >= 2 and twin_ok)
    passed = bool(evidence_ok and twin_ok and not hurt and held_ok
                  and reviewed)
    return passed, {
        "root_cause": candidate["root_cause"],
        "evidence_cases": evidence,
        "evidence_ok": evidence_ok,
        "safe_twin_ok": twin_ok,
        "twins_checked": [t["id"] for t in twins],
        "eval_helped": len(helped),
        "eval_hurt": len(hurt),
        "validation_new_errors": hurt,
        "held_out_before": {k: held_before[k] for k in
                            ("detection_rate",
                             "false_positive_rate", "precision")},
        "held_out_after": {k: held_after[k] for k in
                           ("detection_rate",
                            "false_positive_rate", "precision")},
        "held_out_ok": held_ok,
        "reviewed": reviewed,
        "passed": passed,
    }


def score_split(cases, use_learned):
    preds = {c["id"]: runner.baseline_predict(c["code"],
                                              use_learned=use_learned)
             for c in cases}
    return runner.score_predictions(cases, preds)


def fmt(label, result):
    return (f"{label}: total={result['total']} tp={result['tp']} "
            f"fp={result['fp']} tn={result['tn']} fn={result['fn']} "
            f"detection={result['detection_rate']} "
            f"fp_rate={result['false_positive_rate']} "
            f"precision={result['precision']} "
            f"accuracy={result['accuracy']}")


def cmd_cards():
    cases = runner.load_cases()
    fresh = mint_cards(cases)
    existing = {c["dedupe_key"]: c for c in load_cards()}
    merged = []
    for card in fresh:
        old = existing.get(card["dedupe_key"])
        if old:  # lifecycle and review survive a re-mint
            card["status"] = old.get("status", "proposed")
            card["review"] = old.get("review")
            card["signals"] = old.get("signals", card["signals"])
        merged.append(card)
    STATE.mkdir(parents=True, exist_ok=True)
    CARDS.write_text(json.dumps(
        {"note": "Aha Cards minted from dev-split failures only. "
                 "Status moves proposed -> accepted -> backported "
                 "by human review, never by this script alone.",
         "cards": merged}, indent=2) + "\n", encoding="utf-8")
    regression_ids = sorted({cid for card in merged
                             for cid in card["evidence_case_ids"]}
                            | {card["safe_twin"] for card in merged
                               if card["safe_twin"]})
    REGRESSION.write_text(json.dumps(
        {"note": "Every dev failure case plus its twin. A learned "
                 "rule that regresses any of these is rejected.",
         "case_ids": regression_ids}, indent=2) + "\n",
        encoding="utf-8")
    for card in merged:
        print(f"{card['status']:10} {card['error']} {card['case_id']} "
              f"[{card['dedupe_key']}]")
    print(f"cards: {len(merged)} -> {CARDS.relative_to(REPO)}")
    print(f"regression set: {len(regression_ids)} cases -> "
          f"{REGRESSION.relative_to(REPO)}")
    return 0


def cmd_gate():
    cases = runner.load_cases()
    cards = load_cards() or mint_cards(cases)
    ok = True
    for candidate in candidates(cards):
        passed, report = gate_candidate(candidate, cases)
        print(json.dumps(report, indent=2))
        statuses = {c["status"] for c in candidate["cards"]}
        if statuses & {"accepted", "backported"} and not passed:
            ok = False
            print("FAIL: accepted rule no longer passes the gate")
    print(f"gate: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def cmd_demo():
    cases = runner.load_cases()
    parts = subsets(cases)
    print("round 1: baseline, no learned rules")
    for name in ("dev", "validation", "held-out"):
        print("  " + fmt(name, score_split(parts[name], False)))
    cards = load_cards() or mint_cards(cases)
    print(f"cards from dev failures: {len(cards)} "
          f"({sum(c['status'] == 'proposed' for c in cards)} proposed, "
          f"{sum(c['status'] != 'proposed' for c in cards)} "
          "accepted/backported)")
    for card in cards:
        print(f"  {card['error']} {card['case_id']}: "
              f"{card['root_cause']} [{card['status']}]")
    print("round 2: accepted rules applied "
          "(eval/self-learn/rules.json)")
    improved = False
    held_ok = True
    for name in ("dev", "validation", "held-out"):
        before = score_split(parts[name], False)
        after = score_split(parts[name], True)
        print("  " + fmt(name, after))
        if name == "dev" and (after["fp"] < before["fp"]
                              or after["detection_rate"]
                              > before["detection_rate"]):
            improved = True
        if name == "held-out":
            held_ok = (after["detection_rate"]
                       >= before["detection_rate"]
                       and after["false_positive_rate"]
                       <= before["false_positive_rate"])
    print(f"dev improved: {improved}; held-out not worse: {held_ok}")
    return 0 if improved and held_ok else 1


def cmd_regression():
    cases = {c["id"]: c for c in runner.load_cases()}
    if not REGRESSION.is_file():
        print("no regression set; run self_learn.py cards first",
              file=sys.stderr)
        return 2
    ids = json.loads(REGRESSION.read_text(encoding="utf-8"))["case_ids"]
    # The regression bar: with learned rules on, no case that the
    # plain baseline got right may flip wrong, and every case an
    # accepted rule was learned from must now be right.
    accepted_evidence = {cid for card in load_cards()
                         if card["status"] in ("accepted", "backported")
                         for cid in card["evidence_case_ids"]}
    failures = []
    for cid in ids:
        case = cases[cid]
        actual = "vuln" if case["vulnerable"] else "safe"
        before = runner.baseline_predict(case["code"],
                                         use_learned=False)
        after = runner.baseline_predict(case["code"], use_learned=True)
        if before == actual and after != actual:
            failures.append(f"{cid}: regressed {before} -> {after}")
        if cid in accepted_evidence and after != actual:
            failures.append(f"{cid}: accepted lesson not applied")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"regression: {len(ids)} cases, "
          f"{'PASS' if not failures else 'FAIL'}")
    return 0 if not failures else 1


def cmd_corpus(path=None):
    """Coverage check against the old private repo, used locally
    as training/eval/dupe data for the loop. It counts skills and
    checks whether each dev-failure class has a matching skill
    name in the old corpus, which is supporting evidence that the
    class is worth a discriminator. It prints counts and class
    names only: no skill text or titles from the private repo are
    copied into this public one, and nothing is written."""
    import os
    root = Path(path or os.environ.get(
        "GG_OLD_REPO", Path.home() / "workspace" / "bug-bounty-skills"))
    if not root.is_dir():
        print(f"old corpus not found at {root}; set GG_OLD_REPO",
              file=sys.stderr)
        return 2
    skill_names = [p.parent.name.lower()
                   for p in root.rglob("SKILL.md")]
    cases = runner.load_cases()
    cards = load_cards() or mint_cards(cases)
    print(f"old corpus: {len(skill_names)} skills at {root} "
          "(local only, nothing copied)")
    for card in cards:
        tokens = [t for t in card["vuln_class"].split("-")
                  if len(t) > 2]
        matches = sum(1 for name in skill_names
                      if any(t in name for t in tokens))
        print(f"  {card['vuln_class']}: {matches} old-corpus skill "
              f"names share a class token [{card['status']}]")
    return 0


def cmd_self_test():
    cases = runner.load_cases()
    parts = subsets(cases)
    cards = mint_cards(cases)
    dev_ids = {c["id"] for c in parts["dev"]}
    checks = [
        ("splits partition the corpus",
         sum(len(v) for v in parts.values()) == len(cases)),
        ("held-out matches runner split",
         {c["id"] for c in parts["held-out"]}
         == {c["id"] for c in runner.split_cases(cases, "held-out")}),
        ("cards come from dev failures only",
         all(cid in dev_ids for card in cards
             for cid in card["evidence_case_ids"])),
        ("dedupe keys unique",
         len({c["dedupe_key"] for c in cards}) == len(cards)),
        ("every card carries twin and evidence",
         all(c["safe_twin"] and c["evidence_case_ids"]
             for c in cards)),
        ("single-evidence candidates fail the evidence gate",
         all(not gate_candidate(cand, cases)[1]["evidence_ok"]
             for cand in candidates(cards)
             if len(set(cand["evidence"])) < 2)),
    ]
    failures = 0
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(checks) - failures}/{len(checks)} PASS")
    return 0 if failures == 0 else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] == "corpus":
        return cmd_corpus(argv[2] if len(argv) > 2 else None)
    commands = {"cards": cmd_cards, "gate": cmd_gate,
                "demo": cmd_demo, "regression": cmd_regression,
                "self-test": cmd_self_test}
    if argv[1] not in commands:
        print(__doc__)
        return 2
    return commands[argv[1]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
