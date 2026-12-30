#!/usr/bin/env python3
"""TWAP and multi-source oracle manipulation simulation.

Own-written, stdlib only, offline. Patterns read as ideas from
Drosera TWAP trap examples, Euler price oracle adapters, and
Uniswap v3 TWAP consults; no code taken from any of them.

The hunter supplies price series per source and a manipulation
scenario. The module answers with numbers: TWAP per window,
spot deviation from TWAP and from reference sources, staleness,
and a manipulation cost estimate. The cost figure is a simple
capital-times-duration model, labeled an estimate every time;
it is not a market quote. Verdicts are candidates with numbers
attached, never findings, and claimed severity is passed
through untouched.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _series(spec, name):
    raw = (spec.get("series") or {}).get(name) or []
    out = []
    for value in raw:
        try:
            out.append(float(value))
        except (TypeError, ValueError):
            continue
    return out


def twap(prices, window):
    """Mean of the last `window` observations. A real TWAP
    weights by elapsed time; with one observation per block
    this is the block-weighted equivalent."""
    if not prices or window <= 0:
        return None
    tail = prices[-window:]
    return sum(tail) / len(tail)


def _deviation(value, reference):
    if value is None or not reference:
        return None
    return (value - reference) / reference


def simulate(spec=None):
    spec = spec or {}
    spot = _series(spec, "spot")
    windows = [int(w) for w in (spec.get("windows") or [10, 30, 90])
               if int(w) > 0]
    threshold = float(spec.get("deviation_threshold", 0.05))
    max_age = spec.get("max_age_blocks")
    ages = spec.get("ages") or {}
    result = {"lane": "oracle_sim",
              "claimed_severity": spec.get("claimed_severity"),
              "severity_basis": spec.get("severity_basis"),
              "threshold": threshold}
    if len(spot) < 2:
        result.update({"verdict": "NOT RUN",
                       "reason": "spot series needs at least "
                                 "2 observations"})
        return result
    last = spot[-1]
    result["spot_last"] = last
    result["twap"] = {}
    result["deviation_spot_vs_twap"] = {}
    for window in windows:
        value = twap(spot, window)
        result["twap"][str(window)] = value
        result["deviation_spot_vs_twap"][str(window)] = \
            _deviation(last, value)
    references = {}
    for name in ("chainlink", "pyth", "reference"):
        series = _series(spec, name)
        if series:
            references[name] = {
                "last": series[-1],
                "deviation_spot_vs": _deviation(last, series[-1])}
    result["references"] = references
    stale = []
    if max_age is not None:
        for name, age in ages.items():
            try:
                if float(age) > float(max_age):
                    stale.append(name)
            except (TypeError, ValueError):
                stale.append(name)
    result["stale_sources"] = sorted(stale)
    scenario = spec.get("scenario") or {}
    if scenario:
        skew = float(scenario.get("skew_pct", 0.0))
        blocks = int(scenario.get("skew_blocks", 0))
        capital = float(scenario.get("capital_per_block", 0.0))
        shifts = {}
        for window in windows:
            held = min(blocks, window)
            shifts[str(window)] = skew * held / window if window \
                else None
        result["scenario"] = {
            "skew_pct": skew, "skew_blocks": blocks,
            "twap_shift_by_window": shifts,
            "cost_estimate": capital * blocks,
            "cost_model": "estimate only: capital_per_block x "
                          "skew_blocks; ignores fees, slippage, "
                          "and arbitrage recovery"}
    deviations = [abs(d) for d in
                  result["deviation_spot_vs_twap"].values()
                  if d is not None]
    deviations += [abs(r["deviation_spot_vs"])
                   for r in references.values()
                   if r["deviation_spot_vs"] is not None]
    worst = max(deviations) if deviations else 0.0
    result["worst_deviation"] = worst
    if stale:
        result["verdict"] = "candidate"
        result["reason"] = "stale source(s): %s" % ", ".join(stale)
    elif worst > threshold:
        result["verdict"] = "candidate"
        result["reason"] = ("spot deviates %.2f%% from TWAP or "
                            "reference, over the %.2f%% threshold"
                            % (worst * 100, threshold * 100))
    else:
        result["verdict"] = "no_signal"
        result["reason"] = ("worst deviation %.2f%% within "
                            "threshold" % (worst * 100))
    return result


def fixture():
    """Drosera-shaped lab: 90 stable blocks, 10 skewed blocks.
    Spot ends 50 percent high; the 90-block TWAP barely moves,
    the 10-block TWAP follows the skew. That gap is the signal
    a spot-reading lending market would miss."""
    spot = [100.0] * 90 + [150.0] * 10
    return simulate({
        "series": {"spot": spot,
                   "chainlink": [100.0] * 100},
        "windows": [10, 30, 90],
        "ages": {"spot": 0, "chainlink": 2},
        "max_age_blocks": 10,
        "scenario": {"skew_pct": 0.5, "skew_blocks": 10,
                     "capital_per_block": 100000.0}})


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    return simulate(bundle.get("oracle") or bundle)


def main(argv=None):
    import json
    spec = json.loads(argv[0]) if argv else None
    print(json.dumps(simulate(spec) if spec else fixture(),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
