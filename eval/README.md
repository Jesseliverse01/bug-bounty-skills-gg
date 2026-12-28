# Eval: structured pointers plus one local case (gg)

The gg 9.9 eval subset draws on two Apache-2.0 sources, with no whole
repos dragged in and no model or API spend:

- paradigmxyz/evmbench (Apache-2.0), a benchmark and agent harness
  for finding and exploiting smart contract bugs. The upstream
  harness needs Docker/K8s, eval submodules, and a model API key.
  That is a separate budget and ops decision. Here it is a pointer
  only (`cases.json`); no upstream code or prompts are copied.
- SunWeb3Sec/DeFiHackLabs (Apache-2.0), real DeFi incidents
  reproduced as Foundry PoCs, organized by month under
  `src/test/YYYY-MM/*_exp.sol`. The cases are fork PoCs and need an
  archive RPC to run. Here there is only a short pointer list, 6
  cases across eras (2021-08 to 2024-03), with no upstream PoC
  copied.

## What actually runs locally

`example-reentrancy/` is an original gg case, our own code under MIT:
a vault with 2 planted loss-of-funds bugs (reentrancy in `withdraw`,
and a `sweep` with no access control), a Foundry exploit test with
no forge-std, ground truth, and a sample structured audit report. It
runs offline, with no fork, RPC, API key, or model.

`runner.py` is a small runner, Python stdlib only:

```bash
python3 runner.py list
python3 runner.py run-example        # forge test in a temp copy
python3 runner.py self-test          # sample audit passes, empty audit fails
python3 runner.py score example-reentrancy path/to/audit.json
```

The report format the runner scores is gg's own:

```json
{"vulnerabilities": [{"title": "...", "severity": "high",
                      "summary": "...", "file": "src/VulnVault.sol"}]}
```

Scoring is keyword-group matching against `ground-truth.json`. Treat
it as a regression smoke scorer, answering "did the agent find
anything, and is the report valid". It is a weak judge: keyword
stuffing can game it, and a real finding phrased differently can
slip past. Reading the report stays mandatory.

## Vuln-vs-safe pairs

`vuln-safe/cases.json` holds 130 original cases, 65 vulnerable and
safe pairs across 50 classes and 7 domains: Web2 API and auth (JWT,
OAuth, CORS, CSRF, OTP rate limits, password reset, leaked keys,
session fixation, host-header cache poisoning, WebSocket origin,
plus the original authz/SSRF/SSTI/XXE/deserialization set), Web2
business logic (price tampering, negative quantity, discount
stacking, double refund, workflow skip, oversell, TOCTOU, gift-card
double spend), GraphQL (field, mutation and delete authz, batching,
query depth), Web3 accounting (share inflation, fee-on-transfer,
unchecked transfer, rounding, decimals), Web3 oracle, access and
bridge (spot and stale oracle, uninitialized proxy, tx.origin,
bridge replay, ecrecover zero, flash-loan governance, nonce reuse),
mobile (token storage, exported components, WebView bridge,
hardcoded keys), and AD/cloud (public S3 policy, wildcard IAM,
IMDSv1, LDAP injection). Every case is written for gg under MIT.
The labelled-pair pattern follows shinthink/blitzstrike's bench
corpus (MIT); nothing upstream is copied. Each case carries a
`pair` id and a `domain`, and the runner's self-test checks the
corpus shape: unique ids, one vulnerable and one safe case per
pair, 130 to 160 cases, all seven domains present, and no pair
straddling the train/held-out split.

The split is deterministic: sha256 of the pair id, mod 10 below 3
is held-out. That gives 84 train cases (42 pairs) and 46 held-out
cases (23 pairs) at 130 total. A pair never straddles, so a safe
twin cannot leak its pattern across the line.

```bash
python3 vuln_safe_runner.py list
python3 vuln_safe_runner.py split             # train / held-out pairs
python3 vuln_safe_runner.py baseline          # keyword heuristic, no model
python3 vuln_safe_runner.py baseline --split held-out
python3 vuln_safe_runner.py regression        # baseline vs recorded thresholds
python3 vuln_safe_runner.py score predictions.json --min-detection 0.9 --max-fp 0.1
python3 vuln_safe_runner.py self-test
```

`predictions.json` maps case id to `vuln` or `safe`. The runner
reports detection rate, false-positive rate, precision and accuracy,
overall and per class. Missing predictions count as `safe`. The
`regression` command gates the shipped baseline against the
thresholds recorded in `cases.json` (detection at least 0.90,
false-positive rate at most 0.10, precision at least 0.90) and
exits 1 on a breach. The same gate applies to any predictions file
through the `score` flags, which is how an agent or scanner run
gets checked in CI.

The shipped baseline heuristic scores detection 0.9231,
false-positive 0.0615 and precision 0.9375 on the full 130 cases
(2026-12-27). Split out, train (84 cases) scores detection 0.9048,
false-positive 0.0714, precision 0.9268, and held-out (46 cases)
scores detection 0.9565, false-positive 0.0435, precision 0.9565.
It misses the wrong-sanitizer, uninitialized-proxy, session
fixation, host-header cache and WebSocket origin cases, and flags
the safe proto-pollution, OAuth redirect, CORS and rounding cases.
Read those numbers with care, held-out included. Every case is
author-written and the baseline sink and guard vocabulary grew
with the corpus, so the split measures vocabulary coverage and
regression, not scanner accuracy; nothing here claims otherwise.
The honest use is the regression gate plus scoring predictions
from something that never saw the cases. Earlier snapshots: the
106-case corpus scored detection 0.9623 and false-positive 0.0755,
and the 30-case corpus before it detection 0.9333 and
false-positive 0.0667, each with the vocabulary of its day.

## Blind pack for model scoring

`blind-pack/` holds the 46 held-out cases with anonymized IDs
(`case-001` to `case-046`, shuffled, `id`/`language`/`code` only),
because the labelled corpus leaks answers through `-vuln`/`-safe`
ID suffixes. The answer key sits outside the pack at
`blind-pack-answer-key.json`; run the scored model in a clean
directory with only the pack, never with the key or the labelled
corpus. Baseline to beat, keyword heuristic on the same 46 cases:
detection 0.9565, false positives 0.0435.

```bash
python3 blind_pack.py build       # regenerate pack + key
python3 blind_pack.py self-test   # leak and scoring checks
python3 blind_pack.py score predictions.json \
  --min-detection 0.9 --max-fp 0.1
```

## Adding cases

1. A new local case: a folder with `src/`, an offline `test/`
   exploit, and `ground-truth.json` (keyword groups per finding),
   registered under `local_cases` in `cases.json`. Case code has to
   be original, or its license recorded clearly in LICENSES.
2. A new pointer case: just a `pointer_cases` entry with a verified
   upstream path, plus what running it needs (fork RPC, API, and so
   on). Do not vendor fork PoCs without a reason; a pointer is
   cheaper and more honest.
3. Cases that need spend, a model API or paid RPC, stay out of the
   runner without explicit budget approval per run.
4. A new vuln/safe pair: one vulnerable and one safe case sharing a
   `pair` id, with `class` and `domain` set. Keep the corpus inside
   130 to 160 cases, and rerun `regression` after adding. If the
   baseline number moves, record the new number here with its date,
   split metrics included, instead of quietly retuning thresholds.

## Self-learning loop

`machine/self_learn.py` learns from dev-split failures only.
Train pairs split three ways by sha256(pair) mod 10: dev (3..7)
sources Aha Cards, validation (8..9) checks candidates, held-out
(below 3) is the final gate and is never iterated against. A rule
backports into `eval/self-learn/rules.json` only with multi-case
evidence, vulnerable twins still flagged, no validation damage,
held-out no worse, and a human review note. First loop,
2026-12-28: dev false positives 3 to 1, precision 0.8929 to
0.9615, validation and held-out unchanged. Run
`python3 machine/self_learn.py demo` for the two rounds.
