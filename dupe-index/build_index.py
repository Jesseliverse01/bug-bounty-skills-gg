#!/usr/bin/env python3
"""Build dupe-index/index.json from the old bug-bounty-skills repo.

Two GitHub API requests total, both through the gh CLI:
  1. git tree (recursive)  -> every SKILL.md path
  2. contents/INDEX.md     -> one-line description per skill, if parseable

Skill bodies are never downloaded. The index is name/path/keywords plus
the truncated INDEX.md description, which is enough for a first-pass
dupe check before adding a skill to this repo.

Usage: python3 build_index.py
Requires: gh CLI authenticated (gh auth status).
"""
import base64
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = "Jesseliverse01/bug-bounty-skills"
OUT = Path(__file__).resolve().parent / "index.json"

# INDEX.md lines look like: - `group/skill-name` — description text
INDEX_LINE = re.compile(r"^-\s+`([^`/]+)/([^`]+)`\s+—\s*(.*)$")
# Some descriptions in the old INDEX are leftover YAML markers, not text.
JUNK_DESCRIPTIONS = {"", ">", ">-", "|", "|-"}


def gh_api(endpoint):
    proc = subprocess.run(
        ["gh", "api", endpoint], capture_output=True, text=True
    )
    if proc.returncode != 0:
        sys.exit(f"gh api {endpoint} failed:\n{proc.stderr.strip()}")
    return json.loads(proc.stdout)


def fetch_descriptions():
    """Return {(group, name): description} from the old repo INDEX.md.

    Best effort: any failure returns {} and the index is built from
    paths alone.
    """
    try:
        data = gh_api(f"repos/{REPO}/contents/INDEX.md")
        text = base64.b64decode(data["content"]).decode("utf-8", "replace")
    except SystemExit:
        print("warning: could not fetch INDEX.md, continuing without "
              "descriptions", file=sys.stderr)
        return {}
    descriptions = {}
    for line in text.splitlines():
        m = INDEX_LINE.match(line.strip())
        if not m:
            continue
        group, name, desc = m.group(1), m.group(2), m.group(3).strip()
        if desc in JUNK_DESCRIPTIONS:
            desc = ""
        descriptions[(group, name)] = desc
    return descriptions


def main():
    tree = gh_api(f"repos/{REPO}/git/trees/main?recursive=1")
    if tree.get("truncated"):
        print("warning: GitHub truncated the tree response; "
              "index may be incomplete", file=sys.stderr)

    descriptions = fetch_descriptions()

    entries = []
    for node in tree.get("tree", []):
        path = node.get("path", "")
        if node.get("type") != "blob" or not path.endswith("/SKILL.md"):
            continue
        parts = path.split("/")
        # Normal layout: skills/<group>/<name>/SKILL.md
        # Two skills sit one level up: skills/<name>/SKILL.md, and the old
        # INDEX lists those as <name>/<name>, so group falls back to name.
        if len(parts) >= 4:
            group, name = parts[1], parts[-2]
        elif len(parts) == 3:
            group = name = parts[1]
        else:
            continue
        entries.append({
            "name": name,
            "path": path,
            "group": group,
            "keywords": [k for k in re.split(r"[-_]", name.lower()) if k],
            "description": descriptions.get((group, name), ""),
        })

    entries.sort(key=lambda e: e["path"])
    OUT.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")

    with_desc = sum(1 for e in entries if e["description"])
    print(f"wrote {OUT}")
    print(f"entries: {len(entries)} "
          f"({with_desc} with description, "
          f"{len(entries) - with_desc} without)")


if __name__ == "__main__":
    main()
