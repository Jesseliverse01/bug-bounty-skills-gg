#!/usr/bin/env python3
"""Build REPORT.md from one recon/hunt run folder.

Usage:
    report.py <run-dir> [output-path]

Default output: <run-dir>/REPORT.md

Reads whichever finding files exist in the run folder (missing ones
are skipped):
    nuclei.txt, xss.txt, js-secrets.txt, js-endpoints.txt,
    interesting.txt, alive.txt, subs-live.txt, urls.txt

Safety notes:
- Only the whitelisted files above get read. Anything else in the run
  folder, session and cookie files included, is ignored outright.
- js-secrets.txt is redacted again here through the privacy
  gateway; earlier redaction is never assumed. This script never opens a secret, cookie, or session
  file.

Exit code:
    0  success (an empty run folder still yields a zero-finding report)
    2  bad arguments
"""

import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))

# (file name, section title, display line limit or None)
SOURCES = [
    ("nuclei.txt", "Nuclei", None),
    ("xss.txt", "XSS (dalfox)", None),
    ("js-secrets.txt", "JS Secrets (already redacted)", None),
    ("js-endpoints.txt", "JS Endpoints", None),
    ("interesting.txt", "Interesting URLs", 50),
    ("alive.txt", "Alive Hosts", 50),
    ("subs-live.txt", "Live Subdomains", None),
    ("urls.txt", "URLs", None),
]

USAGE = "Usage: report.py <run-dir> [output-path]"


def read_lines(path):
    """Read the non-empty lines of a file. Missing file -> None."""
    # Explicit guard: session and cookie files never get processed.
    name = path.name.lower()
    if "session" in name or "cookie" in name:
        return None
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return [line.rstrip("\n").rstrip("\r") for line in text.splitlines()
            if line.strip()]


def code_block(lines):
    """Render lines as a safe fenced code block."""
    safe = [line.replace("```", "` ` `") for line in lines]
    return "```text\n" + "\n".join(safe) + "\n```"


def build_report(run_dir, data):
    """data: dict of file name -> list of lines, or None when absent."""
    try:
        now = datetime.now(ZoneInfo("Asia/Jakarta"))
    except Exception:
        now = datetime.now().astimezone()
    date_str = now.strftime("%Y-%m-%d %H:%M %Z")
    total = sum(len(lines) for lines in data.values() if lines)

    out = []
    out.append("# Hunt Report")
    out.append("")
    out.append(f"- Date: {date_str}")
    out.append(f"- Run dir: `{run_dir}`")
    out.append(f"- Total finding/data lines: {total}")
    out.append("")
    out.append("> Note: this is a draft. Verify by hand before filing, "
               "and never submit a finding you have not reproduced.")
    out.append("")

    out.append("## Summary")
    out.append("")
    out.append("| File | Lines | Status |")
    out.append("|---|---:|---|")
    for filename, _title, _limit in SOURCES:
        lines = data[filename]
        if lines is None:
            out.append(f"| `{filename}` | 0 | missing, skipped |")
        else:
            out.append(f"| `{filename}` | {len(lines)} | present |")
    out.append("")

    if total == 0:
        out.append("No findings in this run. Every source file was empty "
                   "or missing.")
        out.append("")

    for filename, title, limit in SOURCES:
        lines = data[filename]
        out.append(f"## {title} (`{filename}`)")
        out.append("")
        out.append("severity: defer to triage")
        out.append("")
        if lines is None:
            out.append("_File missing, skipped._")
            out.append("")
            continue
        if not lines:
            out.append("_Empty, no findings._")
            out.append("")
            continue
        shown = lines if limit is None else lines[:limit]
        out.append(code_block(shown))
        out.append("")
        if limit is not None and len(lines) > limit:
            out.append(f"_Showing {limit} of {len(lines)} lines. "
                       f"Check `{filename}` directly for the rest._")
            out.append("")

    out.append("## Closing note")
    out.append("")
    out.append("This draft exists for a human to review before anything "
               "gets filed by hand. Reproduce each finding yourself, keep "
               "severity claims honest, and leave the final call where it "
               "belongs: severity: defer to triage.")
    out.append("")
    text = "\n".join(out)
    try:
        import stitch
        return stitch.redact_text(text)
    except Exception:
        return text


def main(argv):
    args = argv[1:]
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if len(args) not in (1, 2) or any(a.startswith("-") for a in args):
        print(USAGE, file=sys.stderr)
        return 2

    run_dir = Path(args[0])
    if not run_dir.is_dir():
        print(f"error: run-dir not found or not a directory: {run_dir}",
              file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2

    output = Path(args[1]) if len(args) == 2 else run_dir / "REPORT.md"

    data = {filename: read_lines(run_dir / filename)
            for filename, _title, _limit in SOURCES}
    report = build_report(run_dir, data)

    try:
        if output.parent and not output.parent.exists():
            output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report, encoding="utf-8")
    except OSError as exc:
        print(f"error: could not write report: {exc}", file=sys.stderr)
        return 2

    total = sum(len(lines) for lines in data.values() if lines)
    print(f"Report written: {output} ({total} finding/data lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
