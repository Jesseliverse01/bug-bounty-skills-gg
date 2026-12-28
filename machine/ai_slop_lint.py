#!/usr/bin/env python3
"""AI-slop lint for report prose. Stdlib only.

Flags the writing patterns the humanizer skill (blader/humanizer,
MIT) ranks strongest: not-X-but-Y contrasts, em dashes, bold
labels, staged openers, forced triads, stock AI words, one-line
closers, chatbot residue. This is a style gate, not a detector
and not a promise that any detector will pass the text.

Usage: ai_slop_lint.py <file.md> [--json]   exit 1 on findings
"""
import argparse
import json
import re
import sys
from pathlib import Path

STOCK = ["delve", "tapestry", "testament", "pivotal", "landscape",
         "leverage", "utilize", "furthermore", "moreover", "notably",
         "crucial", "robust", "seamless", "comprehensive", "furthermore",
         "in conclusion", "it is worth noting", "plays a vital role"]
OPENERS = [r"^\s*in today'?s\b", r"^\s*when it comes to\b",
           r"^\s*let'?s (?:dive|explore|unpack)\b", r"^\s*here'?s the thing\b",
           r"^\s*at the end of the day\b", r"^\s*in the world of\b"]
RESIDUE = [r"hope this helps", r"feel free to", r"as an ai\b",
           r"great question", r"certainly[!,]", r"i'?d be happy to"]


def lint(text):
    findings = []
    # Strip fenced code: commands and payloads are not prose.
    prose = re.sub(r"```.*?```", "", text, flags=re.S)
    lines = prose.splitlines()
    for i, line in enumerate(lines, 1):
        low = line.lower()
        if re.search(r"\bnot (?:just |only )?[^.,;]{2,60},? but\b", low) or \
           re.search(r"\bisn'?t [^.,;]{2,60}[.;] it'?s\b", low):
            findings.append((i, "not-x-but-y", line.strip()[:100]))
        if "—" in line:
            findings.append((i, "em-dash", line.strip()[:100]))
        if re.match(r"\s*[-*]\s+\*\*[^*]{2,40}:\*\*", line):
            findings.append((i, "bold-label", line.strip()[:100]))
        for pat in OPENERS:
            if re.search(pat, low):
                findings.append((i, "staged-opener", line.strip()[:100]))
        for pat in RESIDUE:
            if re.search(pat, low):
                findings.append((i, "chatbot-residue", line.strip()[:100]))
        for word in STOCK:
            if re.search(r"\b" + re.escape(word) + r"\b", low):
                findings.append((i, "stock-word:" + word, line.strip()[:100]))
        # Forced triad: "a, b, and c" three times or more in one line.
        if len(re.findall(r"\b\w+, \w+, and \w+\b", low)) >= 2:
            findings.append((i, "forced-triads", line.strip()[:100]))
    # One-line closer: final non-empty line is a short standalone claim.
    tail = [ln for ln in lines if ln.strip() and not ln.startswith("#")]
    if len(tail) >= 4:
        last = tail[-1].strip()
        if 10 < len(last) < 70 and last.endswith(".") and \
                not last.startswith(("-", "|", "`")):
            findings.append((len(lines), "possible-one-line-closer", last))
    return [{"line": n, "rule": r, "text": t} for n, r, t in findings]


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    findings = lint(Path(a.file).read_text(encoding="utf-8", errors="replace"))
    if a.json:
        print(json.dumps({"ok": not findings, "findings": findings}, indent=2))
    elif findings:
        for f in findings:
            print(f"{a.file}:{f['line']}: {f['rule']}: {f['text']}")
    else:
        print(f"{a.file}: clean")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
