#!/usr/bin/env python3
"""Engineer-to-engineer finding report, humanized by construction.

Takes a finding JSON (title, target, summary, impact, steps[],
negative_control, evidence[], severity_basis) and writes a report
in English, Indonesian, or Chinese. The prose is plain on purpose:
facts first, no staged opener, no bold labels, no em dashes.
Output must pass ai_slop_lint before this script calls it done.

Usage: human_report.py finding.json --lang en|id|zh [--out REPORT.md]
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ai_slop_lint import lint  # noqa: E402

T = {
    "en": dict(summary="What happens", impact="Impact", repro="Reproduction",
               control="Negative control", evidence="Evidence",
               basis="Severity basis",
               intro="I found this while testing {target} with my own test accounts."),
    "id": dict(summary="Yang terjadi", impact="Dampak", repro="Reproduksi",
               control="Kontrol negatif", evidence="Bukti",
               basis="Dasar severity",
               intro="Saya menemukan ini saat menguji {target} dengan akun test sendiri."),
    "zh": dict(summary="问题描述", impact="影响", repro="复现步骤",
               control="阴性对照", evidence="证据",
               basis="严重程度依据",
               intro="我在用自己的测试账号测试 {target} 时发现了这个问题。"),
}


def build(f, lang="en"):
    t = T[lang]
    out = [f"# {f['title']}", "",
           t["intro"].format(target=f.get("target", "the target")), "",
           f"## {t['summary']}", "", f["summary"], "",
           f"## {t['impact']}", "", f["impact"], "",
           f"## {t['repro']}", ""]
    for i, step in enumerate(f.get("steps", []), 1):
        out.append(f"{i}. {step}")
    out += ["", f"## {t['control']}", "", f.get("negative_control", ""), ""]
    if f.get("evidence"):
        out += [f"## {t['evidence']}", ""]
        out += [f"- `{e}`" for e in f["evidence"]]
        out.append("")
    if f.get("severity_basis"):
        out += [f"## {t['basis']}", "", f["severity_basis"], ""]
    out += ["I can share the raw requests and responses behind each step on request.", ""]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("finding")
    p.add_argument("--lang", default="en", choices=sorted(T))
    p.add_argument("--out")
    a = p.parse_args(argv)
    f = json.loads(Path(a.finding).read_text())
    text = build(f, a.lang)
    findings = lint(text)
    if findings:
        print(json.dumps({"ok": False, "lint": findings}, indent=2))
        return 1
    if a.out:
        Path(a.out).write_text(text)
    else:
        print(text)
    print(json.dumps({"ok": True, "lang": a.lang, "lint": "clean"}),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
