# Draft writing design

How drafts in this repo get written, so a finding report, a README
change, or a message to a program reads like the hunter wrote it.
The rules come from the humanizer skill already in this repo at
`skills/curated/humanizer/` (blader/humanizer v5.0.2, MIT). This
file is the short operating version. When the two disagree, the
skill wins for English prose. Indonesian drafts follow the same
shape with the owner's register on top.

## What the pass is for

A triager reads hundreds of reports. Ours should sound like an
engineer who ran the test and is telling another engineer what
happened. Plain sentences, facts in the order they were observed,
no sales pitch. The pass changes how the draft reads. It never
changes what the draft claims.

This is a writing standard. It does not promise that any detector
will score the text one way or the other, and nobody should write
toward a detector. Write toward the reader.

## What never changes in the pass

Copy these exactly, character for character:

- Code, commands, paths, URLs, and payloads.
- Numbers, dates, amounts, block heights, and version strings.
- Direct quotations, including their punctuation.
- Names of people, programs, contracts, and files.
- The claimed severity and the strength of the conclusion.
- Requests, deadlines, and exceptions the reader must act on.
- The line between a cause and a correlation, a plan and a
  promise, an attempt and a result.

If a sentence is wrong on the facts, fix the facts in the open and
say so in the handoff. A style pass is the wrong place to quietly
move a claim.

## Draft shape for a finding report

`machine/human_report.py` already builds this shape from a finding
JSON, in English, Indonesian, or Chinese. Hand-written drafts
follow the same order:

1. Title that names the bug and the surface, in plain words.
2. One line on how it was found, with own test accounts where that
   is true.
3. What happens, in observed order.
4. Impact, measured where it can be measured.
5. Reproduction steps a triager can run without guessing.
6. Negative control, showing the same path behaving normally.
7. Evidence list, hashes and files, nothing decorative.
8. Severity basis in the program's own language.

Stop at the draft. Sending, replying, and closing stay with the
owner, same as everywhere else in this repo.

## Voice

Write to one reader. A report goes to a triager. A README change
goes to the next hunter who clones the repo. A message to the
owner goes in the owner's register, short and direct.

Keep the writer's real reactions where they carry information.
Frustration after a long repro is information. So is uncertainty.
Cutting both makes the text sound generated even when every fact
is right.

Odd details stay. The endpoint that only breaks on Tuesdays, the
error string nobody documented, the step that needed two tries.
Those details are how a reader knows a person was there.

## Patterns to cut on sight

The skill ranks these. The short list covers most drafts:

- Contrast staging. Delete the half nobody argued against and
  state the point once.
- One-line closers that repeat the paragraph as a verdict.
- Staged openers that announce the topic before saying anything.
- Forced triads where two items, or four, would be honest.
- Em dashes as decoration. Use a comma, a period, or brackets.
- Bold labels starting every bullet. Headings and plain bullets
  carry structure fine on their own.
- Inflated claims. If the proof shows one account, the draft says
  one account.
- Stock filler words. The lint list in `machine/ai_slop_lint.py`
  names the usual ones.
- Chatbot residue at the edges of the text, greetings and sign
  offs the writer never typed.
- Hedging stacked on hedging. One honest qualifier beats three.

Keep a pattern when it is doing real work. A true correction needs
both halves. A deliberate short sentence after a long one is
rhythm. The rule is to notice, then decide.

## The pass, step by step

1. Read the whole draft before touching a line. Find the point
   and the paragraphs that make the same move twice.
2. Mark the protected material listed above. It does not move.
3. Rewrite the passages that sound staged. Merge, split, or
   reorder where the order fights the reader.
4. Read the result aloud, or close enough. If the writer would
   not say it to this reader, rewrite it again.
5. Compare against the original. Quotations, numbers, severity,
   and the conclusion must match exactly.
6. Run the lint. Fix what it flags or write down why a flag stays.

```bash
python3 machine/ai_slop_lint.py path/to/draft.md
python3 machine/human_report.py finding.json --lang en --out REPORT.md
```

The lint is a gate with a denominator. A draft that never ran it
is labelled NOT RUN in the handoff, the same as any other stage
in this repo. A clean lint means the known tells are absent. It
says nothing about whether the finding is real. Proof gates
decide that, earlier in the pipeline.

## Indonesian drafts

Same shape, owner's register. Short sentences. Technical terms
stay in English where that is how hunters here talk. Slang from
the owner stays when the owner wrote it, and stays out when the
reader is a program team. Numbers and code follow the same
protection rules.

## Where this sits in the pipeline

Draft writing is the last stage, after peer review. The evidence
verifier, fork proof, and dupe check decide whether a finding
exists, and this file decides how the finding reads once it does, with
unproven findings labelled unproven in the handoff no matter how clean
the prose came out or how confident the draft sounds to its own writer.

## The loop that keeps learning

This file is not static. `machine/humanize_learn.py` turns every
draft cycle into masked lessons in an append-only ledger, so the
standard compounds instead of resetting each session:

1. Before drafting, recall: `humanize_learn.py recall LEDGER
   "report web2"` ranks lessons from past edits and outcomes for
   this kind of draft. Read them before the first line.
2. After the pass, record the edit: `record-edit LEDGER
   before.md after.md`. Lint patterns the edit removed become
   pattern lessons. Protected material that moved becomes a
   warning, never a style win.
3. Record the lint run either way: `record-lint LEDGER draft.md`.
   Clean rate needs a denominator.
4. When the program answers, record it: `record-outcome LEDGER
   draft.md accepted`. Pending stays out of the denominator,
   bounced is never-submitted, needs-info becomes a gap lesson
   with the triager feedback attached.
5. Lessons seen three times or more get promoted as proposals
   for this file or the lint list: `promote LEDGER`. A proposal
   is text for the owner to merge. Nothing auto-edits this file.

Lessons are masked before storage, hosts, emails, IPs, tokens,
cookies, and keys, and a lesson still carrying a secret pattern
after masking is refused. The ledger lives outside the repo with
the hunt records, never in the public tree. MCP:
`humanize_record_edit`, `humanize_record_outcome`,
`humanize_recall`, `humanize_auto`. Lab: `labs/humanize-learn/`.
The same loop shape watches agent quality under
`QUALITY.md`, with scoring detail in `BENCHMARK.md`:
`machine/quality_learn.py` records benchmark runs as masked
lessons, recalls them ranked by lane weakness, and promotes
recurring report-lane and severity lessons as proposals for this file, which the owner merges by hand when they hold up.
