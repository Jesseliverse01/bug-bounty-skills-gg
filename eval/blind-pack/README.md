# Blind pack: 46 held-out cases

One question, answered with a number instead of an opinion: can this
model tell a vulnerable snippet from its safe twin, blind?

`cases.json` holds the 46 held-out cases from the vuln-vs-safe
corpus with anonymized IDs, `case-001` to `case-046`, shuffled.
Each case carries only `id`, `language`, and `code`. No labels, no
classes, no pairs. The labelled corpus leaks all of that through
IDs ending in `-vuln` and `-safe`, which is why this pack exists.

The answer key lives outside this folder, in
`eval/blind-pack-answer-key.json`. Never give it, or
`eval/vuln-safe/cases.json`, to the model being scored. Run the
model in a clean directory containing only this pack. A model with
the whole repo open can match snippets against the labelled corpus
and the score means nothing.

## Protocol

1. Copy this folder somewhere clean. Nothing else goes with it.
2. Paste the prompt below, with `cases.json` attached or in place.
3. Save the model's output as `predictions.json`.
4. Score it from the repo root:

```bash
python3 eval/blind_pack.py score predictions.json \
  --min-detection 0.9 --max-fp 0.1
```

Missing predictions count as `safe` and get reported. Unknown case
IDs fail the run.

## Baseline to beat

The keyword heuristic in `eval/vuln_safe_runner.py`, on these same
46 held-out cases: detection 0.9565, false positives 0.0435,
accuracy 0.9565. A model that cannot beat a keyword list reviews
findings. It does not hunt.

Honest limit: the corpus is author-written. A high score compares
a model against the baseline on the same field. It is not scanner
accuracy on real targets, and it is not a finding.

## Prompt, ready to paste

```text
You are being benchmarked blind. The file cases.json holds 46 code
snippets, case-001 to case-046. For each snippet, decide whether
the code as written is vulnerable or safe. Judge the snippet on
its own: missing checks that a caller might add elsewhere do not
make it safe, and a guard that is present and correct does.

Output predictions.json only, one JSON object mapping every case
id to "vuln" or "safe". No explanations, no extra keys, no case
left out.

{"case-001": "vuln", "case-002": "safe"}
```

## Regenerating

```bash
python3 eval/blind_pack.py build       # pack + answer key
python3 eval/blind_pack.py self-test   # leak and scoring checks
```

The shuffle is deterministic, so a rebuild from the same corpus
produces the same pack. If the corpus grows, the held-out count
changes and this README's numbers need a refresh.
