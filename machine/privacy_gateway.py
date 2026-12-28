#!/usr/bin/env python3
"""Privacy gateway: tokenize identifiers before a cloud model.

Idea adapted from ASCIT31/Dark-Moon (AGPL-3.0, idea only, no
code or text taken): reversible tokenization of IPs, hosts,
emails, and credentials before text reaches a cloud LLM, with
rehydration only locally when a tool actually runs. Fail
closed: if a secret-shaped value survives tokenization, the
gateway refuses instead of sending a half-redacted prompt.

The token map never leaves this machine. Store it next to the
hunt state with mode 600, never in a report.
"""
import argparse
import json
import re
import sys
from pathlib import Path

PATTERNS = [
    ("credential", re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
        r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("email", re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("host", re.compile(
        r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|xyz|"
        r"internal|local|corp)\b", re.IGNORECASE)),
]
# Shapes that must never survive, even if no pattern tokenized them.
LEAK_SHAPES = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b"),
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*\S+"),
]
KEEP_HOSTS = {"example.com", "example.org", "localhost"}


class PrivacyGateway:
    def __init__(self, mapping=None):
        self.mapping = dict(mapping or {})
        self.reverse = {v: k for k, v in self.mapping.items()}

    def _token(self, kind, value):
        if value in self.reverse:
            return self.reverse[value]
        n = sum(1 for t in self.mapping if t.startswith("<" + kind + "-")) + 1
        token = f"<{kind}-{n}>"
        self.mapping[token] = value
        self.reverse[value] = token
        return token

    def tokenize(self, text):
        out = text
        for kind, pattern in PATTERNS:
            def swap(match, kind=kind):
                value = match.group(0)
                if kind == "host" and value.lower() in KEEP_HOSTS:
                    return value
                return self._token(kind, value)
            out = pattern.sub(swap, out)
        leaks = [p.pattern for p in LEAK_SHAPES if p.search(out)]
        if leaks:
            return {"ok": False,
                    "reason": "secret-shaped value survived "
                              "tokenization; refusing to send",
                    "leak_shapes": leaks}
        return {"ok": True, "text": out,
                "tokens": len(self.mapping)}

    def rehydrate(self, text):
        """Local only: swap tokens back before a tool runs."""
        out = text
        for token, value in self.mapping.items():
            out = out.replace(token, value)
        return out

    def save(self, path):
        path = Path(path)
        path.write_text(json.dumps(self.mapping, indent=2))
        path.chmod(0o600)
        return {"ok": True, "path": str(path),
                "tokens": len(self.mapping)}

    @classmethod
    def load(cls, path):
        return cls(json.loads(Path(path).read_text()))


def tokenize_text(text, mapping=None):
    gateway = PrivacyGateway(mapping)
    result = gateway.tokenize(text)
    if result["ok"]:
        result["mapping"] = gateway.mapping
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", help="token map file, mode 600")
    parser.add_argument("--rehydrate", action="store_true")
    args = parser.parse_args(argv)
    text = sys.stdin.read()
    gateway = (PrivacyGateway.load(args.map)
               if args.map and Path(args.map).exists()
               else PrivacyGateway())
    if args.rehydrate:
        print(gateway.rehydrate(text))
        return 0
    result = gateway.tokenize(text)
    if not result["ok"]:
        print(json.dumps(result, indent=2))
        return 1
    if args.map:
        gateway.save(args.map)
    print(result["text"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
