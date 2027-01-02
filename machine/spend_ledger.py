#!/usr/bin/env python3
"""Spend ledger: reserve before dispatch, reconcile after.

Budget caps that only stop after the fact cannot stop one
expensive call already in flight. This ledger reserves the
estimated cost and tokens before a model or tool call is
dispatched. An unknown estimate stops dispatch outright; the
worker never guesses a price and hopes. After the call, the
reservation settles against actuals and the difference returns
to the pool. The ledger persists as JSON so spend survives a
restart, and per-provider totals stay visible.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


class SpendLedger:
    def __init__(self, cap_cost=None, cap_tokens=None,
                 path=None, state=None):
        self.cap_cost = cap_cost
        self.cap_tokens = cap_tokens
        self.path = Path(path) if path else None
        state = state or {}
        self.reservations = state.get("reservations") or {}
        self.settled = state.get("settled") or []
        self._seq = int(state.get("seq") or 0)

    def _reserved_totals(self):
        cost = sum(r["est_cost"] for r in
                   self.reservations.values())
        tokens = sum(r["est_tokens"] for r in
                     self.reservations.values())
        return cost, tokens

    def _settled_totals(self):
        cost = sum(r["cost"] for r in self.settled)
        tokens = sum(r["tokens"] for r in self.settled)
        return cost, tokens

    def totals(self):
        r_cost, r_tokens = self._reserved_totals()
        s_cost, s_tokens = self._settled_totals()
        return {"reserved_cost": round(r_cost, 6),
                "reserved_tokens": r_tokens,
                "settled_cost": round(s_cost, 6),
                "settled_tokens": s_tokens,
                "committed_cost": round(r_cost + s_cost, 6),
                "committed_tokens": r_tokens + s_tokens,
                "cap_cost": self.cap_cost,
                "cap_tokens": self.cap_tokens,
                "remaining_cost": None if self.cap_cost is None
                else round(self.cap_cost - r_cost - s_cost, 6),
                "remaining_tokens":
                None if self.cap_tokens is None else
                self.cap_tokens - r_tokens - s_tokens}

    def reserve(self, est_cost, est_tokens, label="call",
                provider=None):
        """Reserve before dispatch; unknown cost stops dispatch."""
        if est_cost is None or est_tokens is None:
            return {"verdict": "refused",
                    "reason": "unknown cost estimate; dispatch "
                              "stops, never guessed",
                    "dispatch": "NOT RUN"}
        est_cost = float(est_cost)
        est_tokens = float(est_tokens)
        if est_cost < 0 or est_tokens < 0:
            return {"verdict": "refused",
                    "reason": "negative estimate",
                    "dispatch": "NOT RUN"}
        totals = self.totals()
        if self.cap_cost is not None and \
                totals["committed_cost"] + est_cost \
                > self.cap_cost:
            return {"verdict": "refused",
                    "reason": "reservation exceeds cost cap",
                    "dispatch": "NOT RUN", "totals": totals}
        if self.cap_tokens is not None and \
                totals["committed_tokens"] + est_tokens \
                > self.cap_tokens:
            return {"verdict": "refused",
                    "reason": "reservation exceeds token cap",
                    "dispatch": "NOT RUN", "totals": totals}
        self._seq += 1
        raw = f"{self._seq}:{label}:{est_cost}:{est_tokens}"
        reservation_id = "rsv-" + hashlib.sha256(
            raw.encode()).hexdigest()[:12]
        self.reservations[reservation_id] = {
            "id": reservation_id, "label": str(label),
            "provider": provider, "est_cost": est_cost,
            "est_tokens": est_tokens}
        self._persist()
        return {"verdict": "reserved",
                "reservation_id": reservation_id,
                "est_cost": est_cost, "est_tokens": est_tokens,
                "totals": self.totals()}

    def settle(self, reservation_id, actual_cost,
               actual_tokens):
        """Reconcile a reservation against actual spend."""
        reservation = self.reservations.pop(reservation_id,
                                            None)
        if reservation is None:
            return {"verdict": "unknown-reservation",
                    "reservation_id": reservation_id}
        row = {"reservation_id": reservation_id,
               "label": reservation["label"],
               "provider": reservation.get("provider"),
               "est_cost": reservation["est_cost"],
               "est_tokens": reservation["est_tokens"],
               "cost": float(actual_cost or 0),
               "tokens": float(actual_tokens or 0)}
        row["cost_delta"] = round(
            row["cost"] - row["est_cost"], 6)
        self.settled.append(row)
        self._persist()
        return {"verdict": "settled", "row": row,
                "totals": self.totals()}

    def release(self, reservation_id):
        """Give a reservation back without spending."""
        gone = self.reservations.pop(reservation_id, None)
        self._persist()
        return {"verdict": "released" if gone else
                "unknown-reservation",
                "reservation_id": reservation_id,
                "totals": self.totals()}

    def per_provider(self):
        out = {}
        for row in self.settled:
            provider = row.get("provider") or "unknown"
            bucket = out.setdefault(
                provider, {"calls": 0, "cost": 0.0,
                           "tokens": 0.0})
            bucket["calls"] += 1
            bucket["cost"] = round(
                bucket["cost"] + row["cost"], 6)
            bucket["tokens"] += row["tokens"]
        return out

    def to_dict(self):
        return {"cap_cost": self.cap_cost,
                "cap_tokens": self.cap_tokens,
                "seq": self._seq,
                "reservations": self.reservations,
                "settled": self.settled,
                "totals": self.totals(),
                "per_provider": self.per_provider()}

    def _persist(self):
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(
            {"seq": self._seq,
             "reservations": self.reservations,
             "settled": self.settled}, indent=2),
            encoding="utf-8")

    @classmethod
    def load(cls, path, cap_cost=None, cap_tokens=None):
        state = json.loads(Path(path).read_text(
            encoding="utf-8"))
        return cls(cap_cost=cap_cost, cap_tokens=cap_tokens,
                   path=path, state=state)


def ledger_action(bundle):
    """Stateless MCP/CLI surface over a ledger dict."""
    bundle = bundle or {}
    ledger = SpendLedger(
        cap_cost=bundle.get("cap_cost"),
        cap_tokens=bundle.get("cap_tokens"),
        state=bundle.get("state"))
    action = bundle.get("action") or "totals"
    if action == "reserve":
        out = ledger.reserve(bundle.get("est_cost"),
                             bundle.get("est_tokens"),
                             bundle.get("label") or "call",
                             bundle.get("provider"))
    elif action == "settle":
        out = ledger.settle(bundle.get("reservation_id"),
                            bundle.get("actual_cost"),
                            bundle.get("actual_tokens"))
    elif action == "release":
        out = ledger.release(bundle.get("reservation_id"))
    else:
        out = {"verdict": "totals", "totals": ledger.totals(),
               "per_provider": ledger.per_provider()}
    out["state"] = {"seq": ledger._seq,
                    "reservations": ledger.reservations,
                    "settled": ledger.settled}
    out["findings"] = 0
    out["proof"] = "NOT RUN"
    out["submit"] = "owner-decision-only"
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    print(json.dumps(ledger_action(bundle), indent=2,
                     sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
