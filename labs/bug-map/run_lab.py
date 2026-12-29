#!/usr/bin/env python3
"""Lab: known home skipped pre-hunt, unknown home hunted."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import bug_map  # noqa: E402


def main():
    counts = bug_map.catalog()
    known = [{"title": "Stored XSS in comments, duplicate of #12"},
             {"title": "IDOR on invoice API, paid 2026-11"}]
    check = bug_map.pre_hunt_check(
        ["xss-stored", "idor", "sql-injection"], known)
    mapped = bug_map.map_surface("invoice order api tenant")
    result = {
        "classic": counts["classic"], "modern": counts["modern"],
        "verdict": check["verdict"],
        "skipped": check["skipped_areas"],
        "hunt": check["hunt_areas"],
        "top_home": mapped["mapped"][0]["id"] if mapped["mapped"] else None,
        "empty_corpus": bug_map.pre_hunt_check(["idor"], [])["verdict"],
    }
    print(json.dumps(result, indent=2))
    ok = (counts["classic"] == 35 and counts["modern"] == 35
          and set(check["skipped_areas"]) == {"xss-stored", "idor"}
          and check["hunt_areas"] == ["sql-injection"]
          and result["empty_corpus"] == "incomplete")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
