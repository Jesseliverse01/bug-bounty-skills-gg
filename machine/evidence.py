#!/usr/bin/env python3
"""Evidence packager: turn a recon run folder (or findings JSON) into
one evidence folder per finding, with secrets redacted.

Input, one of:
  --run-dir DIR       recon run folder. Only whitelisted files are read:
                      nuclei.txt, xss.txt, sqli.txt, js-secrets.txt,
                      js-endpoints.txt, interesting.txt, blind.txt
                      (one finding per non-empty line, duplicates dropped).
                      Files with session/cookie in the name are never read.
  --findings-json F   JSON list of findings, or {"findings": [...]}.
                      Each item may carry title/name, severity, url,
                      description, evidence/detail, source, plus
                      structured enrichment (cvss_vector or cvss
                      {vector, score}, impact, fix) and steps:
                      [{action, phase, request, response}] where
                      each step auto-links to its packet files.

Output (default: ./evidence-out):
  index.md                  table of all findings + WIB timestamp
  index.json                machine-readable index (redacted)
  001-<source>-<slug>/
      summary.md            title, source, severity, structured
                            CVSS/impact/fix enrichment, kill-chain
                            delivery table, redacted evidence
      evidence.txt          the redacted evidence text on its own
      packets/              step-N-request.txt and
                            step-N-response.txt, redacted, hashed,
                            linked from the step that produced them

The step-to-packet linking, kill-chain delivery table, and
structured enrichment shapes are own-written implementations of
ideas reviewed in AntiFox (AGPL-3.0). No AntiFox code or text is
used here; this repo is AGPL-3.0. The dual-graph idea was not
taken: machine/attack-graph.py already holds that graph.

Redaction masks, before anything is written: cookie/session/token/
api-key/password/secret values, Authorization headers, Bearer tokens,
JWTs, and common key shapes (AKIA..., ghp_..., sk-..., xox...).
Redaction is best-effort pattern matching, not a guarantee: eyeball the
pack before sharing it. No screenshots are taken (no browser involved).

Examples:
  python3 evidence.py --run-dir ~/workspace/hunt-machine/runs/example-20261227
  python3 evidence.py --findings-json findings.json --out evidence-pack

Exit codes: 0 = pack written (even if zero findings), 2 = bad input.
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:  # no tzdata: WIB is a fixed UTC+7, no DST
    WIB = timezone(timedelta(hours=7), name="WIB")

# Whitelisted run-folder files: filename -> source label.
RUN_FILES = [
    ("nuclei.txt", "nuclei"),
    ("xss.txt", "xss"),
    ("sqli.txt", "sqli"),
    ("js-secrets.txt", "js-secrets"),
    ("js-endpoints.txt", "js-endpoints"),
    ("interesting.txt", "interesting"),
    ("blind.txt", "blind"),
]
MAX_LINE_CHARS = 2000     # evidence snippet cap per finding
REDACTED = "[REDACTED]"

# (pattern, replacement) applied in order. Values after a sensitive key,
# auth headers, and well-known token shapes get masked; URLs and ordinary
# text survive.
_REDACTIONS = [
    # PEM private key blocks
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), REDACTED),
    # Authorization: Bearer/Basic xxx  (and bare "Bearer xxx")
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*\S+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer " + REDACTED),
    # Cookie: a=b; c=d  -> mask every value, keep names for context
    (re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*([^\n]+)"),
     lambda m: m.group(1) + ": " + "; ".join(
         (p.split("=", 1)[0].strip() + "=" + REDACTED) if "=" in p else p.strip()
         for p in m.group(2).split(";"))),
    # key=value / key: value / "key": "value" for sensitive key names
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
                r"auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|"
                r"session[_-]?id|sessionid|session|cookie|private[_-]?key|"
                r"aws[_-]?secret[_-]?access[_-]?key)\b"
                r"(\s*[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\])([^\s\"',;&}\]]+)"),
     r"\1\2" + REDACTED),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b"),
     REDACTED),
    # Well-known key shapes
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), REDACTED),
]


def redact(text):
    """Mask secrets in text. Best-effort; see module docstring."""
    if not text:
        return text
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def slugify(text, max_len=48):
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return (slug[:max_len].strip("-") or "finding")


def now_wib():
    return datetime.now(WIB)


def findings_from_run_dir(run_dir, max_findings):
    """Return (findings, notes). Finding: dict(title, source, severity, evidence)."""
    findings, notes = [], []
    seen = set()
    for filename, source in RUN_FILES:
        if "session" in filename or "cookie" in filename:
            continue  # belt and braces; whitelist already excludes these
        path = run_dir / filename
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            notes.append(f"{filename}: unreadable ({exc.strerror or exc}), skipped")
            continue
        kept = 0
        for line in lines:
            line = line.strip()
            if not line or (source, line) in seen:
                continue
            seen.add((source, line))
            if len(findings) >= max_findings:
                notes.append(f"finding cap {max_findings} reached; "
                             f"remaining lines in {filename} and later files skipped")
                return findings, notes
            findings.append({
                "title": line[:120],
                "source": source,
                "severity": None,
                "url": line if line.lower().startswith(("http://", "https://")) else None,
                "evidence": line[:MAX_LINE_CHARS],
            })
            kept += 1
        notes.append(f"{filename}: {kept} finding(s)")
    return findings, notes


def findings_from_json(path, max_findings):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise ValueError(f"cannot read findings JSON {path}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"findings JSON does not parse: {exc}")
    if isinstance(data, dict):
        items = data.get("findings") or data.get("results") or []
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("findings JSON must be a list or an object with 'findings'")
    if not isinstance(items, list):
        raise ValueError("'findings' must be a list")

    findings, notes = [], []
    for item in items:
        if len(findings) >= max_findings:
            notes.append(f"finding cap {max_findings} reached; rest skipped")
            break
        if isinstance(item, str):
            item = {"title": item, "evidence": item}
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("name") or
                    item.get("url") or "untitled finding")
        evidence_parts = []
        for key in ("description", "evidence", "detail", "details", "raw"):
            if item.get(key):
                evidence_parts.append(str(item[key]))
        if not evidence_parts:
            # Fall back to the whole item, redacted like everything else.
            evidence_parts.append(json.dumps(item, indent=2, default=str))
        findings.append({
            "title": title[:200],
            "source": str(item.get("source") or "json"),
            "severity": str(item["severity"]) if item.get("severity") else None,
            "url": str(item["url"]) if item.get("url") else None,
            "evidence": "\n".join(evidence_parts)[:MAX_LINE_CHARS * 4],
            "cvss_vector": item.get("cvss_vector") or (
                (item.get("cvss") or {}).get("vector")
                if isinstance(item.get("cvss"), dict) else None),
            "impact": item.get("impact"),
            "fix": item.get("fix") or item.get("remediation"),
            "steps": item.get("steps") or [],
        })
    notes.append(f"{path}: {len(findings)} finding(s)")
    return findings, notes



KILL_CHAIN_PHASES = [
    "recon", "weaponization", "delivery", "exploitation",
    "installation", "command-and-control", "actions-on-objective",
]


def _enrichment(finding):
    """Structured CVSS/impact/fix block. CVSS is computed from the
    vector when one is supplied, through machine/chain_plan.py;
    severity wording still defers to the program."""
    out = {}
    vector = finding.get("cvss_vector")
    if vector:
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from chain_plan import cvss31
            scored = cvss31(vector)
            out["CVSS"] = (f"{scored['base_score']} "
                           f"({scored['severity']}) {vector}")
        except Exception:
            out["CVSS vector"] = str(vector)
    if finding.get("impact"):
        out["Impact"] = redact(str(finding["impact"]))
    if finding.get("fix"):
        out["Fix"] = redact(str(finding["fix"]))
    return out


def _write_steps(finding, folder):
    """Write each step's request/response packet, redacted and
    hashed, and return rows linking step to packet files. A step
    without packets still appears, marked with a dash, so a gap in
    the chain is visible instead of silent."""
    steps = finding.get("steps") or []
    if not isinstance(steps, list) or not steps:
        return []
    packets = folder / "packets"
    rows = []
    for i, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            step = {"action": str(step)}
        phase = str(step.get("phase", "exploitation")).lower()
        if phase not in KILL_CHAIN_PHASES:
            phase = "exploitation"
        row = {"step": i, "phase": phase,
               "action": redact(str(step.get("action", ""))),
               "request_file": None, "response_file": None,
               "request_sha256": None, "response_sha256": None}
        for kind in ("request", "response"):
            raw = step.get(kind)
            if raw:
                packets.mkdir(parents=True, exist_ok=True)
                text = redact(str(raw))
                name = f"step-{i}-{kind}.txt"
                (packets / name).write_text(text + "\n",
                                            encoding="utf-8")
                row[f"{kind}_file"] = f"packets/{name}"
                row[f"{kind}_sha256"] = hashlib.sha256(
                    text.encode("utf-8")).hexdigest()
        rows.append(row)
    rows.sort(key=lambda r: (KILL_CHAIN_PHASES.index(r["phase"]),
                             r["step"]))
    return rows


def write_pack(findings, notes, out_dir, origin_label):
    stamp = now_wib()
    stamp_human = stamp.strftime("%Y-%m-%d %H:%M:%S %Z (Asia/Jakarta)")
    stamp_iso = stamp.isoformat(timespec="seconds")
    out_dir.mkdir(parents=True, exist_ok=True)

    index_rows = []
    for i, f in enumerate(findings, start=1):
        title = redact(f["title"])
        evidence = redact(f["evidence"])
        url = redact(f["url"]) if f["url"] else None
        severity = f["severity"] or "defer to triage"
        folder = out_dir / f"{i:03d}-{slugify(f['source'], 24)}-{slugify(title)}"
        folder.mkdir(parents=True, exist_ok=True)

        summary = [
            f"# {title}",
            "",
            f"- Source: {f['source']}",
            f"- Severity: {severity}",
            f"- Packaged: {stamp_human}",
        ]
        if url:
            summary.append(f"- URL: {url}")
        enrichment = _enrichment(f)
        if enrichment:
            summary += ["", "## Enrichment", ""]
            summary += [f"- {k}: {v}" for k, v in enrichment.items()]
        step_rows = _write_steps(f, folder)
        if step_rows:
            summary += ["", "## Kill-chain delivery", "",
                        "| Step | Phase | Action | Request | Response |",
                        "|---:|---|---|---|---|"]
            for row in step_rows:
                summary.append(
                    f"| {row['step']} | {row['phase']} | "
                    f"{row['action'].replace('|', '/')[:80]} | "
                    f"{row['request_file'] or '-'} | "
                    f"{row['response_file'] or '-'} |")
        summary += [
            "",
            "## Evidence (redacted)",
            "",
            "```text",
            evidence.replace("```", "` ` `"),
            "```",
            "",
            "## Reproduction",
            "",
            "TODO (human): exact steps, request/response, and impact. "
            "Verify the finding yourself before reporting; do not "
            "overclaim severity.",
            "",
            "Secrets in this folder were pattern-redacted automatically. "
            "Check for anything the patterns missed before sharing.",
            "",
        ]
        (folder / "summary.md").write_text("\n".join(summary), encoding="utf-8")
        (folder / "evidence.txt").write_text(evidence + "\n", encoding="utf-8")
        index_rows.append({
            "id": i,
            "folder": folder.name,
            "title": title,
            "source": f["source"],
            "severity": severity,
            "url": url,
            "enrichment": enrichment,
            "steps": step_rows,
        })

    index_md = [
        "# Evidence pack",
        "",
        f"- Packaged: {stamp_human}",
        f"- Origin: {origin_label}",
        f"- Findings: {len(index_rows)}",
        "",
        "| # | Source | Severity | Title | Folder |",
        "|---:|---|---|---|---|",
    ]
    for r in index_rows:
        title_cell = r["title"].replace("|", "\\|")[:100]
        index_md.append(f"| {r['id']} | {r['source']} | {r['severity']} | "
                        f"{title_cell} | `{r['folder']}/` |")
    if not index_rows:
        index_md.append("")
        index_md.append("No findings in the input. Nothing packaged.")
    if notes:
        index_md += ["", "## Input notes", ""] + [f"- {n}" for n in notes]
    index_md += [
        "",
        "Redaction is pattern-based and best-effort. Review before sharing. "
        "Severity is defer-to-triage unless the input supplied one.",
        "",
    ]
    (out_dir / "index.md").write_text("\n".join(index_md), encoding="utf-8")
    (out_dir / "index.json").write_text(json.dumps({
        "tool": "evidence.py",
        "packaged_at_wib": stamp_iso,
        "origin": origin_label,
        "finding_count": len(index_rows),
        "notes": notes,
        "findings": index_rows,
    }, indent=2) + "\n", encoding="utf-8")
    return stamp_human


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="evidence.py",
        description="Package recon findings into one redacted evidence "
                    "folder per finding (WIB timestamps, no screenshots).",
        epilog="Redaction is pattern-based best-effort: review the pack "
               "before sharing it.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--run-dir", help="recon run folder (whitelisted .txt files)")
    src.add_argument("--findings-json", help="JSON list / {\"findings\": [...]} file")
    p.add_argument("--out", default="evidence-out",
                   help="output directory (default: %(default)s)")
    p.add_argument("--max-findings", type=int, default=500,
                   help="cap on packaged findings (default: %(default)s)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.max_findings < 1:
        print("error: --max-findings must be >= 1", file=sys.stderr)
        return 2
    try:
        if args.run_dir:
            run_dir = Path(args.run_dir)
            if not run_dir.is_dir():
                print(f"error: run-dir not found / not a directory: {run_dir}",
                      file=sys.stderr)
                return 2
            findings, notes = findings_from_run_dir(run_dir, args.max_findings)
            origin = f"run-dir {run_dir}"
        else:
            findings, notes = findings_from_json(args.findings_json,
                                                 args.max_findings)
            origin = f"findings-json {args.findings_json}"
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    try:
        stamp = write_pack(findings, notes, out_dir, origin)
    except OSError as exc:
        print(f"error: cannot write evidence pack: {exc.strerror or exc}",
              file=sys.stderr)
        return 2
    print(f"Evidence pack: {len(findings)} finding(s) -> {out_dir}  [{stamp}]")
    for note in notes:
        print(f"  {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
