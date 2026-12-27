---
name: dupe-check
description: Duplicate and known-issue check before submitting any bug-bounty finding. Fingerprints the root cause, then searches Jesse's old bug-bounty-skills corpus, the web3-audit-corpus, disclosed reports, program known-issues, and GitHub history for the same bug. Use after a finding looks real and before writing the report, or when triage says duplicate/known and an appeal needs root-cause comparison.
---

# Dupe Check

Built 2026-12-27. A real bug that someone else reported first pays zero.
This check runs after validation, before report writing. Ten minutes here
beats a closed-duplicate verdict after submission.

## Step 1 — Fingerprint the root cause

Write the fingerprint before searching anything:
- Component and exact function/endpoint/contract
- Broken invariant in one sentence ("withdraw updates principal but not
  pool total on failure")
- Attacker prerequisite (none / user / role / capital)
- Impact and who loses what
- The one code line or config that is wrong

Search by root cause, never by symptom or title. Two reports with
different titles and the same broken line are duplicates. Same symptom,
different broken line, is a different bug.

## Step 2 — Search the corpora

Start local and semantic:

```bash
python3 machine/dupe_predict.py "<root-cause fingerprint>" --top 5 --json
```

It blends word TF-IDF, a root-cause concept ontology, and character
trigrams over the 945-entry dupe index plus the full text of every
repo skill, offline. Neighbours come with shared concepts and terms,
so you diff root causes instead of titles. Record the output as the
finding's structured `dupe_check` (top_score, band, neighbours,
differentiated_root_cause); peer review rejects High/Critical
claims without it, and a likely-dupe band without a written
root-cause difference. The scorer is a deterministic local
approximation, not a neural embedding; `dupe_predict.py eval`
shows its precision/recall on labeled paraphrase pairs. It prompts
the read, it never rules.

Then the wider corpora:

1. **Old repo corpus** — `Jesseliverse01/bug-bounty-skills` (939 skills,
   training/dupe-check set). Grep INDEX.md and skill bodies for the
   function name, error string, and bug-class keywords. Check `hunts/`
   dupe maps and park notes for the same target.
2. **Web3 audit corpus** — `web3-audit-corpus` (12,767 audits, 175,640
   findings). Search protocol type + bug class; if the same pattern was
   paid or published in a fork/sibling protocol, assume hunters know it.
3. **Disclosed reports** — HackerOne/Bugcrowd disclosures for the program
   and same-stack programs; CBH skills carry 681 disclosed patterns,
   check the matching `cbh-hunt-*` skill's report list.
4. **Program known-issues** — scope page, FAQ, known-issues list,
   previous audit reports of the target itself. Audited-and-accepted
   issues pay nothing.
5. **GitHub history** — issues, PRs, commits, and security advisories on
   the target repo. Search exact function names and error strings. A fix
   commit or open issue on the same line means known.
6. **Fork check (Web3)** — is the code a fork of a known protocol? Search
   the upstream's audits and disclosures for the same function.

## Step 3 — Verdict

- **LIKELY DUPE** — same root cause found in any corpus, disclosed
  report, known-issues, or target history. Park it; do not submit.
  Exception: program pays duplicates or the earlier report was closed
  invalid and yours proves impact they missed. Say so explicitly.
- **KNOWN PATTERN, FRESH INSTANCE** — class is famous, this target's
  instance is not documented. Submittable, but expect fast triage;
  lead with target-specific impact and numbers.
- **FRESH** — no match anywhere. Submittable; still note searches run.
- **UNCERTAIN** — partial matches with different root cause. Write the
  difference in one sentence. If you cannot, treat as LIKELY DUPE.

## Step 4 — Record

Attach to the finding: fingerprint, corpora searched, closest matches
with links, verdict, and the one-sentence difference from the nearest
match. This record doubles as the appeal draft if triage closes it as
duplicate or known issue: appeal only on root-cause difference, never
on impact re-argument alone.

## Rules

- Never submit to "see what happens" on a LIKELY DUPE; it burns hunter
  reputation and signal on managed platforms.
- First-reporter programs pay only the first complete report; a thin
  earlier report can still block a complete later one. Check dates.
- Jesse decides submit or park; this skill only delivers the verdict
  and evidence.
