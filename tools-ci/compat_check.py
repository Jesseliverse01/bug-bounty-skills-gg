#!/usr/bin/env python3
"""Python 3.10 compatibility check without a 3.10 interpreter.

Parses every machine/tools-ci/release-qa source with the 3.10 grammar
(ast feature_version) and flags stdlib names that only exist on 3.11+,
unless the file guards them with a fallback import.
"""

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEW_IN_311 = [
    "tomllib",
    "datetime.UTC",
    "StrEnum",
    "ExceptionGroup",
    "BaseExceptionGroup",
    "typing.Self",
    "asyncio.TaskGroup",
]
GUARD = re.compile(r"except (ImportError|ModuleNotFoundError)|sys\.version_info")


def check_file(path):
    src = path.read_text(errors="replace")
    problems = []
    try:
        ast.parse(src, feature_version=(3, 10))
    except SyntaxError as exc:
        problems.append(f"{path.relative_to(ROOT)}: 3.10 grammar: {exc.msg}")
    guarded = bool(GUARD.search(src))
    for name in NEW_IN_311:
        if re.search(r"\b" + re.escape(name) + r"\b", src) and not guarded:
            problems.append(f"{path.relative_to(ROOT)}: {name} needs 3.11+ or a fallback")
    return problems


def main():
    problems = []
    for folder in ("machine", "tools-ci", "release-qa"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            if ".cache" in path.parts or "tests" in path.parts or path.name == "compat_check.py":
                continue
            problems += check_file(path)
    for problem in problems:
        print(problem)
    print(f"compat: {len(problems)} problem(s) for Python 3.10 floor")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
