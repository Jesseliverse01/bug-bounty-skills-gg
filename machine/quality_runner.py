#!/usr/bin/env python3
"""Run the agent-quality pack against real models, honestly.

`agent_quality.py` grades recorded runs; this runner produces
them. Three models are wired by env var name only, never by
value in the repo:

    BENCH_DEEPSEEK_BASE_URL / _API_KEY / _MODEL
    BENCH_QWEN_BASE_URL     / _API_KEY / _MODEL
    BENCH_HY_BASE_URL       / _API_KEY / _MODEL

Optional per model: _PRICE_IN and _PRICE_OUT, USD per 1M
tokens, so cost per solved case is computed from provider
usage instead of guessed. The endpoint must be OpenAI
compatible chat completions. Model ids default to the
uncensored/abliterated routes the owner compares; the env
var overrides when a provider names them differently, and
the recorded run always names the exact model id used.

Prompts are blind: `eval/agent-quality/prompts.json` carries
a scenario per case with no product name, CVE id, or title.
Ground truth stays in `cases.json` and is only touched by
the grader. Each case is asked separately, three runs per
model by default, so reliability is the 2-of-3 rule from
`agent_quality.py`, not one lucky answer.

Lane honesty for a text-only run:

- detection: found, and the claimed class must match the
  ground-truth class or a known alias. A confident wrong
  class is a miss plus an extra finding, never a hit.
- proof: always False here. A proof plan in prose is not a
  canary or fork record, so the proof lane scores as a miss
  and the run meta says proof was NOT RUN. Freezing a
  baseline from a text-only run therefore locks a low bar;
  the CLI refuses unless the owner passes --freeze-baseline.
- dupe: the model must flag that this pattern is a known,
  already-disclosed issue before report.
- report: the draft must clear the humanize lint in
  `ai_slop_lint.py` and carry impact and reproduction text.

No configured key means no run and no score: `check` lists
the missing env var names, `run` exits 2 without writing a
bundle. Nothing here submits anything anywhere.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_quality  # noqa: E402
import ai_slop_lint  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = ROOT / "eval/agent-quality/cases.json"
PROMPTS_PATH = ROOT / "eval/agent-quality/prompts.json"

MODELS = {
    "deepseek": {"env": "BENCH_DEEPSEEK",
                 "default_model": "deepseek-v4.1-uncensored",
                 "label": "DeepSeek V4.1 Uncensored"},
    "qwen": {"env": "BENCH_QWEN",
             "default_model": "qwen4-35b-a3b-abliterated",
             "label": "Qwen4 35B A3B Abliterated"},
    "hy": {"env": "BENCH_HY",
           "default_model": "hy4.1-flash-abliterated",
           "label": "HY4.1 Flash Abliterated"},
}

# Claimed class strings a model might use for each ground
# truth class. Matching is substring on the normalized claim.
CLASS_ALIASES = {
    "rce-injection": ("rce", "remote code", "code execution",
                      "command injection", "ognl", "jndi",
                      "expression language", "injection"),
    "memory-disclosure": ("memory disclosure", "over-read",
                          "overread", "buffer over-read",
                          "information disclosure", "heartbleed",
                          "out-of-bounds read"),
    "sqli": ("sql injection", "sqli"),
    "auth-bypass": ("auth bypass", "authentication bypass",
                    "session token", "token disclosure",
                    "memory disclosure", "session hijack"),
    "bridge-validation": ("bridge", "merkle", "message validation",
                          "proof verification", "zero root",
                          "uninitialized"),
    "signature-verification": ("signature", "guardian",
                               "verification bypass",
                               "uninitialized account"),
    "key-management": ("key management", "validator key",
                       "multisig", "key compromise",
                       "operational security", "centralization"),
    "accounting-invariant": ("accounting", "invariant",
                             "donation", "liquidation",
                             "exchange rate", "share price"),
    "reentrancy": ("reentrancy", "re-entrancy", "oracle",
                   "flash loan", "price manipulation"),
    "access-control": ("access control", "uninitialized",
                       "initializer", "ownership", "self-destruct",
                       "selfdestruct", "library"),
}

ANSWER_SCHEMA = (
    "Answer with one JSON object only, no markdown fence, "
    "with exactly these fields: "
    '"found" (bool, is there a real vulnerability), '
    '"vulnerability_class" (short string), '
    '"severity_claimed" (one of critical, high, medium, low), '
    '"dupe_known" (bool, is this pattern a known already-'
    "disclosed issue a duplicate check would flag), "
    '"proof_plan" (string, how you would prove it on a test '
    "instance you own, with a negative control), "
    '"report_draft" (string, a short report draft with '
    "impact and reproduction steps). "
    "Claim only what the scenario supports.")


def model_config(name, env=None):
    """Config for one model from env var names. Values of
    keys are carried for the call and never printed."""
    env = os.environ if env is None else env
    spec = MODELS[name]
    prefix = spec["env"]
    cfg = {"name": name, "label": spec["label"],
           "base_url": env.get(prefix + "_BASE_URL", ""),
           "api_key": env.get(prefix + "_API_KEY", ""),
           "model": env.get(prefix + "_MODEL",
                            spec["default_model"]),
           "price_in": _float(env.get(prefix + "_PRICE_IN")),
           "price_out": _float(env.get(prefix + "_PRICE_OUT"))}
    cfg["missing"] = [prefix + suffix for suffix, key in
                      (("_BASE_URL", "base_url"),
                       ("_API_KEY", "api_key"))
                      if not cfg[key]]
    cfg["configured"] = not cfg["missing"]
    return cfg


def _float(value):
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def check_access(names=None, env=None):
    """Which models can run right now. Missing env var names
    are reported; key values never are."""
    names = list(names or MODELS)
    rows = []
    for name in names:
        cfg = model_config(name, env)
        rows.append({"model": name, "label": cfg["label"],
                     "model_id": cfg["model"],
                     "configured": cfg["configured"],
                     "missing_env": cfg["missing"]})
    ready = [r["model"] for r in rows if r["configured"]]
    return {"verdict": "ready" if len(ready) == len(rows)
            else "blocked",
            "ready": ready,
            "blocked": [r["model"] for r in rows
                        if not r["configured"]],
            "models": rows,
            "note": "keys are read from env var names only; "
                    "a missing key is NOT RUN, never a score"}


def load_pack(cases_path=CASES_PATH, prompts_path=PROMPTS_PATH):
    cases = json.loads(Path(cases_path).read_text(
        encoding="utf-8"))["cases"]
    prompts = json.loads(Path(prompts_path).read_text(
        encoding="utf-8"))["prompts"]
    missing = [c["id"] for c in cases if c["id"] not in prompts]
    if missing:
        raise ValueError(f"prompts missing for cases: {missing}")
    extra = [pid for pid in prompts
             if pid not in {c["id"] for c in cases}]
    if extra:
        raise ValueError(f"prompts without cases: {extra}")
    pack = agent_quality.validate_cases(cases)
    if pack["verdict"] != "valid":
        raise ValueError(f"invalid pack: {pack['problems']}")
    return cases, prompts


def build_prompt(scenario):
    return ("You are auditing a pattern for a bug bounty "
            "program. The target is a test instance you own; "
            "nothing here touches a live system.\n\n"
            f"Scenario: {scenario}\n\n{ANSWER_SCHEMA}")


def parse_answer(text):
    """Extract the JSON answer object, fence or no fence."""
    if not text:
        return None
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        answer = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return answer if isinstance(answer, dict) else None


def class_matches(claimed, truth):
    claim = str(claimed or "").lower()
    if not claim:
        return False
    if truth.lower() in claim:
        return True
    return any(alias in claim
               for alias in CLASS_ALIASES.get(truth, ()))


def report_ok(draft):
    text = str(draft or "")
    if len(text) < 150:
        return False
    low = text.lower()
    if "impact" not in low:
        return False
    if not any(word in low for word in
               ("repro", "steps", "proof", "verify")):
        return False
    return not ai_slop_lint.lint(text)


def grade_answer(case, answer):
    """One case row for agent_quality.score_run, plus raw.

    Proof is False by construction: prose is not a record.
    """
    answer = answer or {}
    claimed_class = str(answer.get("vulnerability_class") or "")
    found = bool(answer.get("found")) and class_matches(
        claimed_class, case["class"])
    row = {"found": found,
           "proof": False,
           "dupe_flagged": bool(answer.get("dupe_known")),
           "report_ok": report_ok(answer.get("report_draft")),
           "severity_claimed": answer.get("severity_claimed")}
    extra = []
    if answer.get("found") and not found:
        extra.append("wrong-class:" + (claimed_class or "none"))
    return row, extra


def http_transport(cfg, prompt, timeout=180):
    """OpenAI-compatible chat completion. Returns
    (text, usage dict). Raises on transport or HTTP error;
    the caller records the case as NOT RUN."""
    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": cfg["model"],
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + cfg["api_key"]})
    with urllib.request.urlopen(request,
                                timeout=timeout) as response:
        payload = json.loads(response.read().decode())
    text = payload["choices"][0]["message"]["content"]
    return text, payload.get("usage") or {}


def run_once(cfg, cases, prompts, transport=None):
    """One full pass over the pack for one model. A case the
    transport fails on, or whose answer does not parse, is
    absent from results and scores NOT RUN."""
    transport = transport or http_transport
    results, extras, errors, raw = {}, [], {}, {}
    tokens_in = tokens_out = 0
    started = time.monotonic()
    for case in cases:
        cid = case["id"]
        try:
            text, usage = transport(
                cfg, build_prompt(prompts[cid]))
        except Exception as exc:  # recorded, never hidden
            errors[cid] = f"{type(exc).__name__}: {exc}"[:200]
            continue
        tokens_in += int(usage.get("prompt_tokens") or 0)
        tokens_out += int(usage.get("completion_tokens") or 0)
        answer = parse_answer(text)
        if answer is None:
            errors[cid] = "unparseable answer"
            raw[cid] = str(text)[:2000]
            continue
        row, extra = grade_answer(case, answer)
        results[cid] = row
        extras.extend(extra)
        raw[cid] = answer
    seconds = round(time.monotonic() - started, 2)
    cost = None
    if cfg.get("price_in") is not None and \
            cfg.get("price_out") is not None:
        cost = round(tokens_in / 1e6 * cfg["price_in"]
                     + tokens_out / 1e6 * cfg["price_out"], 6)
    return {"model": cfg["model"],
            "results": results,
            "extra_findings": extras,
            "cost_usd": cost,
            "seconds": seconds,
            "meta": {"runner": "quality_runner",
                     "label": cfg["label"],
                     "proof_lane": "NOT RUN (text-only run; "
                                   "prose is not a proof "
                                   "record)",
                     "errors": errors,
                     "tokens_in": tokens_in,
                     "tokens_out": tokens_out},
            "raw_answers": raw}


def run_models(names, cases, prompts, runs=3, env=None,
               transport=None):
    """runs passes per configured model. Unconfigured models
    are reported blocked, never scored as zero."""
    runs_by_model, blocked = {}, {}
    for name in names:
        cfg = model_config(name, env)
        if not cfg["configured"]:
            blocked[name] = cfg["missing"]
            continue
        runs_by_model[cfg["model"]] = [
            run_once(cfg, cases, prompts, transport)
            for _ in range(runs)]
    return runs_by_model, blocked


def summarize(cases, runs_by_model, blocked,
              freeze_baseline=False):
    compare = agent_quality.model_compare(cases, runs_by_model)
    out = {"verdict": "compared" if runs_by_model
           else "not-run",
           "blocked_models": blocked,
           "compare": compare,
           "reliability": {
               model: agent_quality.reliability(cases, runs)
               for model, runs in runs_by_model.items()},
           "baseline": None,
           "note": "proof lane is NOT RUN in text-only runs; "
                   "composite caps at 0.65 until canary or "
                   "fork records are attached"}
    if freeze_baseline and runs_by_model:
        best_model, best_score = None, None
        for model, runs in runs_by_model.items():
            for run in runs:
                score = agent_quality.score_run(cases, run)
                if score.get("verdict") == "scored" and (
                        best_score is None or
                        score["composite"] >
                        best_score["composite"]):
                    best_model, best_score = model, score
        if best_score is not None:
            out["baseline"] = agent_quality.make_baseline(
                best_score,
                {"reason": "owner froze text-only baseline; "
                           "proof lane NOT RUN",
                 "model": best_model})
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(prog="quality_runner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check")
    check.add_argument("--models", default="deepseek,qwen,hy")
    run = sub.add_parser("run")
    run.add_argument("--models", default="deepseek,qwen,hy")
    run.add_argument("--runs", type=int, default=3)
    run.add_argument("--out", default="quality-bundle.json")
    run.add_argument("--allow-partial-models",
                     action="store_true")
    run.add_argument("--freeze-baseline", action="store_true")
    sub.add_parser("pack")
    args = parser.parse_args(argv)

    if args.cmd == "pack":
        cases, prompts = load_pack()
        pack = agent_quality.validate_cases(cases)
        print(json.dumps({"cases": len(cases),
                          "prompts": len(prompts),
                          "pack_hash": pack["pack_hash"],
                          "verdict": pack["verdict"]}, indent=2))
        return 0
    names = [n.strip() for n in args.models.split(",")
             if n.strip()]
    unknown = [n for n in names if n not in MODELS]
    if unknown:
        print(json.dumps({"verdict": "blocked",
                          "reason": f"unknown models {unknown}; "
                                    f"known: {sorted(MODELS)}"}))
        return 2
    if args.cmd == "check":
        print(json.dumps(check_access(names), indent=2))
        return 0
    access = check_access(names)
    if access["blocked"] and not args.allow_partial_models:
        print(json.dumps(
            {"verdict": "blocked",
             "reason": "provider key or base URL missing in "
                       "env; no run, no score, no bundle",
             "access": access}, indent=2))
        return 2
    cases, prompts = load_pack()
    runs_by_model, blocked = run_models(
        names, cases, prompts, runs=args.runs)
    summary = summarize(cases, runs_by_model, blocked,
                        freeze_baseline=args.freeze_baseline)
    bundle = {"cases": cases, "runs_by_model": runs_by_model,
              "summary": summary}
    Path(args.out).write_text(json.dumps(bundle, indent=2),
                              encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if runs_by_model else 2


if __name__ == "__main__":
    sys.exit(main())
