#!/usr/bin/env python3
"""Structured logging and run metrics for the daemon and autonomous loop.

One JSON object per line, rotating file handler, counters persisted next to
the log so `vulnexgg status` can report what actually ran. No secrets: field
values that look like credentials are redacted before writing.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections import Counter
from logging.handlers import RotatingFileHandler
from pathlib import Path

_SECRET = re.compile(r"(?i)(token|secret|password|api[_-]?key|authorization|cookie)")
DEFAULT_LOG = Path.home() / ".local" / "state" / "vulnexgg" / "events.jsonl"


def _redact(fields: dict) -> dict:
    return {k: ("[REDACTED]" if _SECRET.search(k) else v) for k, v in fields.items()}


class Metrics:
    """Persisted counters: runs, findings, errors, per-lane dispatch."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.counters: Counter = Counter()
        if self.path.exists():
            try:
                self.counters = Counter(json.loads(self.path.read_text()))
            except (ValueError, OSError):
                self.counters = Counter()

    def inc(self, name: str, by: int = 1) -> int:
        self.counters[name] += by
        self.save()
        return self.counters[name]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(dict(self.counters), indent=1, sort_keys=True))

    def snapshot(self) -> dict:
        return dict(self.counters)


class EventLog:
    def __init__(self, path: Path | None = None, max_bytes: int = 1_000_000, backups: int = 3):
        self.path = Path(path) if path else DEFAULT_LOG
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.metrics = Metrics(self.path.with_suffix(".metrics.json"))
        self._logger = logging.getLogger(f"vulnexgg.{self.path}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        if not any(getattr(h, "baseFilename", "") == str(self.path) for h in self._logger.handlers):
            handler = RotatingFileHandler(self.path, maxBytes=max_bytes, backupCount=backups)
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def event(self, kind: str, **fields) -> dict:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "kind": kind, **_redact(fields)}
        self._logger.info(json.dumps(record, sort_keys=True, default=str))
        for handler in self._logger.handlers:
            handler.flush()
        self.metrics.inc(f"event.{kind}")
        return record

    def status(self) -> dict:
        tail = []
        if self.path.exists():
            tail = self.path.read_text(errors="replace").splitlines()[-5:]
        return {
            "log": str(self.path),
            "metrics": self.metrics.snapshot(),
            "recent": [json.loads(x) for x in tail if x.strip()],
        }
