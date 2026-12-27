#!/usr/bin/env python3
"""Evidence vault: write-once capture with SHA-256 manifest + verify.

`capture` copies one file into the vault directory exactly once: if the
name is already in the vault, capture is refused and nothing is
overwritten. Text files are pattern-redacted on the way in (same masks
as evidence.py: token/password/cookie values, Authorization headers,
JWTs, common key shapes), and the hash in the manifest is the hash of
the stored (redacted) copy, so `verify` checks what is actually there.
Binary files are copied byte-for-byte and cannot be redacted.

Vault layout (default ./vault):
  <name>            captured files, flat, write-once
  manifest.json     one entry per capture: name, sha256, size,
                    captured_at_wib, source name, redacted flag, note
  sha256sums.txt    "<sha256>  <name>" lines, `sha256sum -c` compatible

`verify` re-hashes every manifest entry and fails (exit 1) on a changed
byte, a missing file, a size mismatch, a sha256sums.txt that disagrees
with the manifest, or a file in the vault that the manifest does not
know about. That detects tampering after capture; it does not prove
the original capture was honest, and anyone who can rewrite both the
file and the manifest can defeat it. Keep a copy of sha256sums.txt
somewhere else if that matters.

Redaction is best-effort pattern matching, not a guarantee: eyeball a
capture before sharing it.

Examples:
  python3 vault.py capture response.txt --vault evidence-vault
  python3 vault.py capture shot.png --vault evidence-vault --name idor-1.png --note "victim invoice as attacker"
  python3 vault.py list --vault evidence-vault
  python3 vault.py verify --vault evidence-vault

Exit codes: 0 = ok, 1 = verify failed (tamper/missing/extra),
2 = bad input (missing file, name already captured, ...).
Stdlib only, no network.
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

REDACTED = "[REDACTED]"
MANIFEST_NAME = "manifest.json"
SUMS_NAME = "sha256sums.txt"
RESERVED = {MANIFEST_NAME, SUMS_NAME}
MAX_CAPTURE_BYTES = 100 * 1024 * 1024  # sanity cap, evidence not backups

# Same redaction masks as machine/evidence.py, applied in order.
_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), REDACTED),
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*\S+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*([^\n]+)"),
     lambda m: m.group(1) + ": " + "; ".join(
         (p.split("=", 1)[0].strip() + "=" + REDACTED) if "=" in p else p.strip()
         for p in m.group(2).split(";"))),
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
                r"auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|"
                r"session[_-]?id|sessionid|session|cookie|private[_-]?key|"
                r"aws[_-]?secret[_-]?access[_-]?key)\b"
                r"(\s*[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\])([^\s\"',;&}\]]+)"),
     r"\1\2" + REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b"),
     REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), REDACTED),
]


def redact(text):
    """Mask secrets in text. Returns (redacted_text, changed: bool)."""
    original = text
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text, text != original


def now_wib_iso():
    return datetime.now(WIB).isoformat(timespec="seconds")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def load_manifest(vault):
    """Return manifest dict; empty vault -> fresh manifest structure."""
    path = vault / MANIFEST_NAME
    if not path.is_file():
        return {"tool": "vault.py", "version": 1, "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read manifest {path}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"manifest does not parse as JSON: {path}: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"manifest has no 'entries' list: {path}")
    return data


def write_manifest_and_sums(vault, manifest):
    """Rewrite manifest.json + sha256sums.txt from the manifest entries."""
    entries = sorted(manifest["entries"], key=lambda e: e["name"])
    manifest["entries"] = entries
    tmp = vault / (MANIFEST_NAME + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    tmp.replace(vault / MANIFEST_NAME)
    sums = "".join(f"{e['sha256']}  {e['name']}\n" for e in entries)
    tmp = vault / (SUMS_NAME + ".tmp")
    tmp.write_text(sums, encoding="utf-8")
    tmp.replace(vault / SUMS_NAME)


def safe_name(raw):
    """Vault names are flat filenames. Return the name or raise ValueError."""
    name = (raw or "").strip()
    if not name or name in (".", ".."):
        raise ValueError("empty vault name")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"vault name must be a plain filename, no paths: {raw!r}")
    if name in RESERVED or name.endswith(".tmp"):
        raise ValueError(f"vault name is reserved: {name}")
    return name


def prepare_payload(raw):
    """Return (stored_bytes, kind, redacted_changed).

    Text (UTF-8, no NUL bytes) is redacted before storage; anything
    else is stored byte-for-byte and flagged binary.
    """
    if b"\x00" not in raw:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None:
            redacted, changed = redact(text)
            return redacted.encode("utf-8"), "text", changed
    return raw, "binary", False


# ---------------------------------------------------------------- commands

def cmd_capture(args):
    src = Path(args.file)
    if not src.is_file():
        print(f"error: file not found / not a file: {src}", file=sys.stderr)
        return 2
    try:
        name = safe_name(args.name or src.name)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        raw = src.read_bytes()
    except OSError as exc:
        print(f"error: cannot read {src}: {exc.strerror or exc}",
              file=sys.stderr)
        return 2
    if len(raw) > MAX_CAPTURE_BYTES:
        print(f"error: {src} is {len(raw)} bytes, over the "
              f"{MAX_CAPTURE_BYTES}-byte capture cap", file=sys.stderr)
        return 2

    vault = Path(args.vault)
    try:
        vault.mkdir(parents=True, exist_ok=True)
        manifest = load_manifest(vault)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if any(e.get("name") == name for e in manifest["entries"]):
        print(f"error: '{name}' is already in the vault; capture is "
              "write-once, refusing to overwrite (use --name for a new "
              "capture)", file=sys.stderr)
        return 2

    payload, kind, changed = prepare_payload(raw)
    dest = vault / name
    try:
        # 'xb' = exclusive create: fails if the file exists, even if the
        # manifest somehow does not know about it. That is the write-once
        # guarantee, not a check-then-write race.
        with open(dest, "xb") as fh:
            fh.write(payload)
    except FileExistsError:
        print(f"error: '{name}' already exists in {vault}; capture is "
              "write-once, refusing to overwrite", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot write {dest}: {exc.strerror or exc}",
              file=sys.stderr)
        return 2

    entry = {
        "name": name,
        "sha256": sha256_hex(payload),
        "size": len(payload),
        "kind": kind,
        "redacted": changed,
        "source_name": src.name,
        "captured_at_wib": now_wib_iso(),
        "note": redact(args.note)[0] if args.note else None,
    }
    manifest["entries"].append(entry)
    try:
        write_manifest_and_sums(vault, manifest)
    except OSError as exc:
        # Roll back the capture so file and manifest never disagree.
        try:
            dest.unlink()
        except OSError:
            pass
        print(f"error: cannot update manifest, capture rolled back: "
              f"{exc.strerror or exc}", file=sys.stderr)
        return 2

    note = " (secrets redacted)" if changed else ""
    print(f"Captured {name}  sha256={entry['sha256']}  "
          f"{entry['size']}B {kind}{note}  -> {vault}")
    return 0


def cmd_list(args):
    vault = Path(args.vault)
    if not vault.is_dir():
        print(f"error: vault not found: {vault}", file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(vault)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    entries = manifest["entries"]
    if args.json:
        print(json.dumps(entries, indent=2, ensure_ascii=False))
        return 0
    print(f"Vault {vault}: {len(entries)} capture(s)")
    for e in entries:
        flag = " redacted" if e.get("redacted") else ""
        print(f"  {e['name']}  {e.get('size', '?')}B {e.get('kind', '?')}"
              f"{flag}  sha256={str(e.get('sha256', ''))[:16]}...  "
              f"{e.get('captured_at_wib', '')}")
    return 0


def cmd_verify(args):
    vault = Path(args.vault)
    if not vault.is_dir():
        print(f"error: vault not found: {vault}", file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(vault)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    problems = []
    known = set()
    for entry in manifest["entries"]:
        name = entry.get("name", "")
        known.add(name)
        path = vault / name
        if "/" in name or "\\" in name or name in RESERVED:
            problems.append(f"{name}: unsafe name in manifest")
            continue
        if not path.is_file():
            problems.append(f"{name}: MISSING from vault")
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            problems.append(f"{name}: unreadable ({exc.strerror or exc})")
            continue
        if len(data) != entry.get("size"):
            problems.append(f"{name}: size {len(data)} != manifest "
                            f"{entry.get('size')} (tampered?)")
        digest = sha256_hex(data)
        if digest != entry.get("sha256"):
            problems.append(f"{name}: sha256 mismatch "
                            f"(file {digest[:16]}... != manifest "
                            f"{str(entry.get('sha256', ''))[:16]}...)")

    # sha256sums.txt must agree with the manifest, line for line.
    sums_path = vault / SUMS_NAME
    expected = {e["name"]: e["sha256"] for e in manifest["entries"]}
    if manifest["entries"] and not sums_path.is_file():
        problems.append(f"{SUMS_NAME}: MISSING")
    elif sums_path.is_file():
        seen = {}
        for line in sums_path.read_text(encoding="utf-8",
                                        errors="replace").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                seen[parts[1].strip().lstrip("*")] = parts[0].strip()
        if seen != expected:
            problems.append(f"{SUMS_NAME}: disagrees with manifest")

    # Anything else in the vault is not evidence we captured.
    for path in sorted(vault.iterdir()):
        if path.is_file() and path.name not in known \
                and path.name not in RESERVED:
            problems.append(f"{path.name}: present in vault but not in "
                            "manifest")

    if problems:
        print(f"VERIFY FAILED: {vault} ({len(problems)} problem(s))")
        for problem in problems:
            print(f"  FAIL {problem}")
        return 1
    print(f"VERIFY OK: {vault} ({len(manifest['entries'])} capture(s), "
          "all hashes match)")
    return 0


# ---------------------------------------------------------------- main

def parse_args(argv):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--vault", default="vault",
                        help="vault directory (default: %(default)s)")

    p = argparse.ArgumentParser(
        prog="vault.py",
        description="Write-once evidence vault: SHA-256 manifest, "
                    "secret redaction for text, tamper-detecting verify.",
        epilog="Redaction is pattern-based best-effort: review a capture "
               "before sharing it. No network, stdlib only.")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("capture", parents=[common],
                        help="capture one file into the vault (write-once)")
    sp.add_argument("file", help="file to capture")
    sp.add_argument("--name",
                    help="name inside the vault (default: source filename)")
    sp.add_argument("--note", help="short note stored in the manifest")
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("list", parents=[common], help="list captures")
    sp.add_argument("--json", action="store_true",
                    help="print manifest entries as JSON")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("verify", parents=[common],
                        help="re-hash the vault; exit 1 on any mismatch")
    sp.set_defaults(func=cmd_verify)

    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
