#!/usr/bin/env python3
"""Eval-based skill tier report. Marks, never deletes.

Tier A (proven core): curated skills plus any skill named by the
preset router. These are wired into the machine and exercised by
tests or eval.
Tier B (coverage): upstream auditor and hunting libraries kept for
Critical/High coverage. The router loads a few per phase, so the
count is not context load.
Tier C (candidate review): skills whose name tokens overlap heavily
with another skill in a different group. Candidates for human
review only. Nothing is removed by this script; coverage stays
until Jesse vetoes a group by name.

  skill_tiers.py            print summary
  skill_tiers.py --write    write eval/skill-tiers.md
"""

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
PRESET = SKILLS / "curated" / "bug-bounty-preset-gacor" / "SKILL.md"
OUT = ROOT / "eval" / "skill-tiers.md"
STOP = {"hunt", "audit", "security", "testing", "skill", "skills",
        "the", "and", "for", "with", "cbh"}


def collect():
    skills = []
    for path in sorted(SKILLS.rglob("SKILL.md")):
        rel = path.relative_to(SKILLS)
        if len(rel.parts) < 2:
            continue
        skills.append((rel.parts[0], path.parent.name))
    return skills


def preset_names():
    if not PRESET.exists():
        return set()
    return set(re.findall(r"[a-z0-9][a-z0-9-]{3,}",
                          PRESET.read_text(encoding="utf-8")))


def tokens(name):
    return {t for t in name.split("-") if t not in STOP and len(t) > 2}


def tiers(skills, named):
    tier_a, tier_b = [], []
    for group, name in skills:
        if group == "curated" or name in named:
            tier_a.append((group, name))
        else:
            tier_b.append((group, name))
    by_token = defaultdict(list)
    for group, name in skills:
        for tok in tokens(name):
            by_token[tok].append((group, name))
    candidates = []
    seen = set()
    for group, name in skills:
        mine = tokens(name)
        if len(mine) < 2:
            continue
        for other_group, other in skills:
            if other_group == group or other <= name:
                continue
            shared = mine & tokens(other)
            if len(shared) >= 2 and len(shared) >= len(mine) - 1:
                key = tuple(sorted((name, other)))
                if key not in seen:
                    seen.add(key)
                    candidates.append((name, other, sorted(shared)))
    return tier_a, tier_b, candidates


def render(skills, tier_a, tier_b, candidates):
    groups = Counter(g for g, _ in skills)
    lines = [
        "# Skill tiers (eval-based, no deletions)",
        "",
        f"Total skills: {len(skills)} across {len(groups)} groups.",
        f"Tier A proven core (curated or preset-routed): {len(tier_a)}.",
        f"Tier B coverage libraries: {len(tier_b)}.",
        f"Tier C overlap candidates for human review: {len(candidates)} pairs.",
        "",
        "Nothing here is deleted. Coverage is the point; the router "
        "loads a few skills per phase. Tier C pairs are named so "
        "Jesse can veto or keep each group with eyes open.",
        "",
        "## Groups",
        "",
    ]
    lines += [f"- {g}: {n}" for g, n in sorted(groups.items())]
    sys.path.insert(0, str(ROOT / "machine"))
    try:
        import stitch
        quality = stitch.quality_summary(ROOT)
        lines += ["", "## Depth (measured words per skill)", "",
                  f"- deep (>=2000 words): {quality['deep']}",
                  f"- standard (500-1999): {quality['standard']}",
                  f"- thin (<500): {quality['thin']}",
                  "",
                  "Thin is a label, not a deletion order. The "
                  "router scores depth so a thin skill never "
                  "outranks a deep lane on the same surface.", ""]
    except Exception as exc:
        lines += ["", f"Depth unavailable: {exc}", ""]
    lines += ["", "## Tier C overlap candidates (review only)", ""]
    if candidates:
        lines += [f"- {a} / {b} (shared: {', '.join(s)})"
                  for a, b, s in candidates[:80]]
        if len(candidates) > 80:
            lines.append(f"- ... and {len(candidates) - 80} more pairs")
    else:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    skills = collect()
    tier_a, tier_b, candidates = tiers(skills, preset_names())
    report = render(skills, tier_a, tier_b, candidates)
    if "--write" in argv:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(report, encoding="utf-8")
        print(f"wrote {OUT.relative_to(ROOT)}")
    print(report.split("## Groups")[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
