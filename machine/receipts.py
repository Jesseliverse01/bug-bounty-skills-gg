#!/usr/bin/env python3
"""Receipts v2, audit export, replay lineage, eligible memory.

Every attempt leaves a structured receipt keyed by attempt_id.
Recording the same attempt twice returns the first receipt;
replay never double-counts work or spend. A run exports as one
audit package with its state, receipts, and gate outcomes, so
evidence survives as a single artifact instead of scattered
logs. An interrupted run resumes as a linked child that
inherits only the remaining budget; lineage is explicit and
the budget never silently resets. Lessons enter shared memory
only from eligible receipts, and a lesson still carrying a
secret pattern is refused, never stored.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|"
    r"password)\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
RECEIPT_VERSION = 2
ELIGIBLE_DECISIONS = ("done", "verified", "recorded", "pass")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def make_receipt(run_id, attempt_id, stage, decision,
                 detail="", usage=None, gate=None, extra=None):
    """One structured per-attempt receipt, version 2."""
    if not attempt_id:
        raise ValueError("attempt_id required for idempotency")
    usage = usage or {}
    receipt = {
        "version": RECEIPT_VERSION,
        "run_id": str(run_id or "unknown-run"),
        "attempt_id": str(attempt_id),
        "stage": str(stage),
        "decision": str(decision),
        "detail": str(detail)[:500],
        "usage": {"tokens": float(usage.get("tokens") or 0),
                  "cost": float(usage.get("cost") or 0),
                  "seconds": float(usage.get("seconds") or 0)},
        "gate": gate,
        "extra": extra or {},
    }
    if SECRET.search(json.dumps(receipt, default=str)):
        raise ValueError("secret value in receipt; names only")
    receipt["hash"] = _hash(receipt)[:16]
    return receipt


class ReceiptBook:
    """Idempotent receipt store keyed by attempt_id."""

    def __init__(self, receipts=None):
        self._by_attempt = {}
        for receipt in receipts or []:
            self.add(receipt)

    def add(self, receipt):
        attempt = receipt["attempt_id"]
        if attempt in self._by_attempt:
            return {"recorded": False, "duplicate": True,
                    "receipt": self._by_attempt[attempt]}
        self._by_attempt[attempt] = receipt
        return {"recorded": True, "duplicate": False,
                "receipt": receipt}

    def __len__(self):
        return len(self._by_attempt)

    def totals(self):
        usage = {"tokens": 0.0, "cost": 0.0, "seconds": 0.0}
        for receipt in self._by_attempt.values():
            for key in usage:
                usage[key] += receipt["usage"][key]
        return usage

    def to_dict(self):
        return {"version": RECEIPT_VERSION,
                "receipts": list(self._by_attempt.values()),
                "totals": self.totals()}

    @classmethod
    def from_dict(cls, data):
        return cls((data or {}).get("receipts") or [])

    def save(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2),
                        encoding="utf-8")
        return {"ok": True, "path": str(path),
                "receipts": len(self)}

    @classmethod
    def load(cls, path):
        return cls.from_dict(json.loads(
            Path(path).read_text(encoding="utf-8")))


def audit_export(state, receipts, path):
    """Export one run as a single audit package (zip)."""
    state = state or {}
    book = receipts if isinstance(receipts, ReceiptBook) \
        else ReceiptBook(receipts)
    manifest = {
        "version": RECEIPT_VERSION,
        "run_id": state.get("run_id"),
        "lane": state.get("lane"),
        "status": state.get("status"),
        "completed": state.get("completed") or [],
        "proof": state.get("proof") or "NOT RUN",
        "receipts": len(book),
        "totals": book.totals(),
        "lineage": state.get("lineage"),
        "submit": "owner-decision-only",
    }
    manifest["manifest_hash"] = _hash(manifest)[:16]
    summary_lines = [
        f"run: {manifest['run_id']}",
        f"lane: {manifest['lane']}",
        f"status: {manifest['status']}",
        f"completed: {', '.join(manifest['completed'])}",
        f"proof: {manifest['proof']}",
        f"receipts: {manifest['receipts']}",
        "submit: owner-decision-only",
    ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w",
                         zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(
            manifest, indent=2, sort_keys=True))
        archive.writestr("state.json", json.dumps(
            state, indent=2, sort_keys=True, default=str))
        archive.writestr("receipts.json", json.dumps(
            book.to_dict(), indent=2, sort_keys=True))
        archive.writestr("summary.md",
                         "\n".join(summary_lines) + "\n")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(buffer.getvalue())
    return {"ok": True, "path": str(path),
            "manifest": manifest,
            "bytes": len(buffer.getvalue())}


def replay_child(parent_state):
    """Resume as a linked child inheriting remaining budget.

    The child keeps completed stages and the parent's final
    entry hash as its lineage anchor. Caps shrink by what the
    parent already spent; usage restarts at zero against the
    smaller caps, so total spend across lineage can never
    exceed the original caps.
    """
    parent = json.loads(json.dumps(parent_state or {}))
    caps = dict(parent.get("caps") or {})
    usage = parent.get("usage") or {}
    remaining = {}
    if caps.get("max_steps") is not None:
        remaining["max_steps"] = max(
            0, caps["max_steps"] - int(parent.get("steps") or 0))
    if caps.get("max_wall_seconds") is not None:
        remaining["max_wall_seconds"] = max(
            0.0, caps["max_wall_seconds"]
            - float(usage.get("seconds") or 0))
    if caps.get("max_tokens") is not None:
        remaining["max_tokens"] = max(
            0.0, caps["max_tokens"]
            - float(usage.get("tokens") or 0))
    if caps.get("max_cost") is not None:
        remaining["max_cost"] = max(
            0.0, caps["max_cost"] - float(usage.get("cost") or 0))
    entries = parent.get("entries") or []
    parent_lineage = parent.get("lineage") or {}
    generation = int(parent_lineage.get("generation") or 0) + 1
    parent_run = parent.get("run_id") or "unknown-run"
    child = dict(parent)
    child["run_id"] = f"{parent_run}.child{generation}"
    child["lineage"] = {
        "parent_run_id": parent_run,
        "generation": generation,
        "parent_last_hash": entries[-1]["hash"]
        if entries else "genesis",
        "inherited_remaining_caps": remaining,
    }
    child["caps"] = {**caps, **remaining}
    child["usage"] = {"tokens": 0.0, "cost": 0.0,
                      "seconds": 0.0}
    child["steps"] = 0
    child["status"] = "running"
    child["stop_reason"] = None
    return {"verdict": "child-created", "state": child,
            "lineage": child["lineage"],
            "remaining_caps": remaining,
            "budget_reset": False,
            "findings": 0, "proof": child.get("proof")
            or "NOT RUN", "submit": "owner-decision-only"}


def receipt_eligible(receipt):
    """Eligible receipts are finished, gated, secret-free."""
    receipt = receipt or {}
    if receipt.get("decision") not in ELIGIBLE_DECISIONS:
        return False, "decision not finished"
    gate = receipt.get("gate") or {}
    if gate.get("verdict") in ("gate-stop", "refuted",
                               "duplicate-likely"):
        return False, "gate outcome blocks eligibility"
    if SECRET.search(json.dumps(receipt, default=str)):
        return False, "secret pattern present"
    return True, "eligible"


def shared_memory_add(store, receipt, lesson):
    """Lessons enter shared memory only from eligible receipts."""
    store = list(store or [])
    eligible, reason = receipt_eligible(receipt)
    if not eligible:
        return {"recorded": False, "reason": reason,
                "store": store}
    text = str(lesson or "").strip()
    if not text:
        return {"recorded": False, "reason": "empty lesson",
                "store": store}
    if SECRET.search(text):
        return {"recorded": False,
                "reason": "lesson carries a secret pattern; "
                          "refused, never stored",
                "store": store}
    entry = {"lesson": text[:1000],
             "attempt_id": receipt["attempt_id"],
             "run_id": receipt.get("run_id"),
             "stage": receipt.get("stage")}
    if any(e["attempt_id"] == entry["attempt_id"]
           and e["lesson"] == entry["lesson"] for e in store):
        return {"recorded": False, "duplicate": True,
                "store": store}
    store.append(entry)
    return {"recorded": True, "entry": entry, "store": store}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "export", "replay", "memory"])
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    if args.command == "export":
        out = audit_export(bundle.get("state"),
                           bundle.get("receipts"),
                           args.out or "audit-export.zip")
    elif args.command == "replay":
        out = replay_child(bundle.get("state") or bundle)
    else:
        out = shared_memory_add(bundle.get("store"),
                                bundle.get("receipt"),
                                bundle.get("lesson"))
    print(json.dumps(out, indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
