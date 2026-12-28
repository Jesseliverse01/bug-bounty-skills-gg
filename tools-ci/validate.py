#!/usr/bin/env python3
"""Validate the vulnexgg repo. Python 3 stdlib only.

Checks:
  1. Every skills/**/SKILL.md starts with simple YAML frontmatter
     (--- ... ---) containing non-empty `name:` and `description:`
     fields. Parsed line-by-line by hand; no PyYAML needed.
  2. Total SKILL.md count vs the first "<number> skill(s)" claim in
     README.md and INDEX.md. A mismatch (or no claim found) is a
     WARNING, not a hard failure.
  3. Relative markdown links in README.md, INDEX.md and
     machine/README.md point at files/dirs that exist.
     http(s)://, mailto: and #anchor links are ignored.

Exit code: 1 if a hard check fails (frontmatter or links),
0 otherwise (count warnings alone still exit 0).

Usage: python3 tools-ci/validate.py [repo-root]
Repo root defaults to the parent directory of this script's folder.
"""

import re
import sys
from pathlib import Path
from urllib.parse import unquote

MAX_REPORTED = 20
# First "<number> skill(s)" claim. The optional "agent" covers phrasing
# like "427 agent skills" so the repo's own headline count is found
# before historical numbers mentioned later in the text.
COUNT_RE = re.compile(r"(\d[\d,]*)\s+(?:agent\s+)?skills?\b", re.IGNORECASE)
LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*([^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")
FIELD_RE = re.compile(r"^(name|description)\s*:\s*(.*)$")


def field_has_value(lines, idx, inline_value):
    """True if a frontmatter field has a value inline or as a block scalar."""
    value = inline_value.strip().strip("'\"")
    if value and value not in (">", "|", ">-", "|-", ">+", "|+"):
        return True
    # Block scalar (description: > / |) or empty inline value:
    # look at following indented lines for actual content.
    for nxt in lines[idx + 1:]:
        if not nxt.strip():
            continue
        if nxt[:1] in (" ", "\t"):
            return bool(nxt.strip())
        break
    return False


def check_frontmatter(skill_files, root):
    """Return list of (relative_path, reason) for files that fail."""
    failures = []
    for path in skill_files:
        rel = path.relative_to(root)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            failures.append((rel, "unreadable: %s" % exc))
            continue
        lines = text.lstrip("\ufeff").splitlines()
        if not lines or lines[0].strip() != "---":
            failures.append((rel, "missing opening --- frontmatter"))
            continue
        end = None
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                end = i
                break
        if end is None:
            failures.append((rel, "missing closing --- frontmatter"))
            continue
        found = {}
        for i in range(1, end):
            m = FIELD_RE.match(lines[i])
            if m and m.group(1) not in found:
                found[m.group(1)] = field_has_value(lines[1:end], i - 1, m.group(2))
        missing = [f for f in ("name", "description") if not found.get(f)]
        if missing:
            failures.append(
                (rel, "missing/empty field(s): %s" % ", ".join(missing))
            )
    return failures


def check_count(total, root):
    """Return (warnings, notes) comparing total vs README/INDEX claims."""
    warnings = []
    notes = []
    for name in ("README.md", "INDEX.md"):
        path = root / name
        if not path.is_file():
            warnings.append("%s not found; count claim not checked" % name)
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        m = COUNT_RE.search(text)
        if not m:
            warnings.append(
                "%s: no '<number> skill' pattern found; cannot compare" % name
            )
            continue
        claimed = int(m.group(1).replace(",", ""))
        if claimed == total:
            notes.append("%s claims %d, in sync" % (name, claimed))
        else:
            warnings.append(
                "%s claims %d but actual SKILL.md count is %d"
                % (name, claimed, total)
            )
    return warnings, notes


def check_links(root):
    """Return (broken, checked) for relative markdown links."""
    broken = []
    checked = 0
    for rel in ("README.md", "INDEX.md", "machine/README.md"):
        path = root / rel
        if not path.is_file():
            broken.append((rel, "(file itself missing)"))
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in LINK_RE.finditer(text):
            target = m.group(1).strip().strip("<>")
            if not target or target.startswith(
                ("http://", "https://", "mailto:", "#")
            ):
                continue
            target_path = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not target_path:
                continue
            checked += 1
            if not (path.parent / target_path).exists():
                broken.append((rel, target))
    return broken, checked


def check_preset_refs(root):
    """Preset skill references must resolve (machine/stitch.py)."""
    sys.path.insert(0, str(root / "machine"))
    try:
        import stitch
        return stitch.validate_preset_refs(root)
    except Exception as exc:
        return {"ok": False, "refs": 0, "skills": 0,
                "missing": [f"stitch import failed: {exc}"]}


def main(argv):
    if len(argv) > 1:
        root = Path(argv[1]).resolve()
    else:
        root = Path(__file__).resolve().parents[1]

    hard_fail = False
    warning_count = 0

    skill_files = sorted(root.glob("skills/**/SKILL.md"))
    total = len(skill_files)
    print("Repo root: %s" % root)
    print("SKILL.md total: %d" % total)
    print()

    # 1. Frontmatter (hard fail)
    failures = check_frontmatter(skill_files, root)
    if failures:
        hard_fail = True
        print(
            "FAIL frontmatter: %d/%d SKILL.md missing name/description"
            % (len(failures), total)
        )
        for rel, reason in failures[:MAX_REPORTED]:
            print("  - %s: %s" % (rel, reason))
        if len(failures) > MAX_REPORTED:
            print("  ... and %d more" % (len(failures) - MAX_REPORTED))
    else:
        print("PASS frontmatter: all %d SKILL.md have name + description" % total)

    # 2. Count sync (warning only)
    warnings, notes = check_count(total, root)
    warning_count += len(warnings)
    if warnings:
        print("WARN count: %d warning(s) (actual total %d)" % (len(warnings), total))
        for w in warnings:
            print("  - %s" % w)
        for n in notes:
            print("  - %s" % n)
    else:
        print("PASS count: README.md and INDEX.md in sync at %d" % total)

    # 3. Relative links (hard fail)
    broken, checked = check_links(root)
    if broken:
        hard_fail = True
        print(
            "FAIL links: %d broken relative link(s) out of %d checked"
            % (len(broken), checked)
        )
        for rel, target in broken[:MAX_REPORTED]:
            print("  - %s -> %s" % (rel, target))
        if len(broken) > MAX_REPORTED:
            print("  ... and %d more" % (len(broken) - MAX_REPORTED))
    else:
        print(
            "PASS links: %d relative link(s) checked, none broken" % checked
        )

    # 4. Preset references (hard fail): a routed name that does
    # not exist is a silent hole in the hunt.
    preset = check_preset_refs(root)
    if preset["ok"]:
        print("PASS preset: %d references resolve to skills"
              % preset["refs"])
    else:
        hard_fail = True
        print("FAIL preset: unresolved references: %s"
              % ", ".join(preset["missing"][:MAX_REPORTED]))

    print()
    if hard_fail:
        print("RESULT: FAIL (%d warning(s))" % warning_count)
        return 1
    if warning_count:
        print("RESULT: PASS with %d warning(s)" % warning_count)
        return 0
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
