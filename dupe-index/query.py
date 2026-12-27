#!/usr/bin/env python3
"""Query the dupe index built by build_index.py.

Usage: python3 query.py <keyword...>

Every keyword must match (case-insensitive substring) somewhere in the
skill's name, path, group, keywords, or description. Prints one
"name<TAB>path" line per hit, then a "<n> matches" summary.
Exit code is 0 even when nothing matches.
"""
import json
import sys
from pathlib import Path

INDEX = Path(__file__).resolve().parent / "index.json"


def main(argv):
    if not argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    if not INDEX.exists():
        print(f"{INDEX} not found; run build_index.py first",
              file=sys.stderr)
        return 1

    entries = json.loads(INDEX.read_text(encoding="utf-8"))
    needles = [a.lower() for a in argv]

    hits = []
    for e in entries:
        haystack = " ".join([
            e.get("name", ""),
            e.get("path", ""),
            e.get("group", ""),
            " ".join(e.get("keywords", [])),
            e.get("description", ""),
        ]).lower()
        if all(n in haystack for n in needles):
            hits.append(e)

    for e in hits:
        print(f"{e['name']}\t{e['path']}")
    print(f"{len(hits)} matches")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
