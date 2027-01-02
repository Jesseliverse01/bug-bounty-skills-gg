#!/usr/bin/env python3
"""Provider routing: one path, per-provider cost, no leaks.

Model calls route through one layer so cost lands in one
ledger per provider. Cheap slot carries recon and swarm
volume, strong slot carries verification and proof judgement,
both named by env var; key values never enter the repo or a
record, only whether a name is configured. A local loopback
route never falls back to a remote provider: if local was
asked for and is not configured, the call is NOT RUN instead
of quietly leaving the box. Dispatch reserves spend before
the call and settles after; an unknown estimate stops it.
Tests inject a mock transport. Nothing here dials by itself.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spend_ledger  # noqa: E402

TIER_ENV = {"cheap": "VULNEXGG_MODEL_CHEAP",
            "strong": "VULNEXGG_MODEL_STRONG"}
PROVIDERS = {
    "venice": {"key_env": "VENICE_API_KEY", "remote": True},
    "openrouter": {"key_env": "OPENROUTER_API_KEY",
                   "remote": True},
    "anthropic": {"key_env": "ANTHROPIC_API_KEY",
                  "remote": True},
    "openai": {"key_env": "OPENAI_API_KEY", "remote": True},
    "gemini": {"key_env": "GEMINI_API_KEY", "remote": True},
    "xai": {"key_env": "XAI_API_KEY", "remote": True},
    "local": {"key_env": "VULNEXGG_LOCAL_MODEL_URL",
              "remote": False},
}
DEFAULT_ORDER = ("venice", "openrouter", "anthropic",
                 "openai", "gemini", "xai")


def _configured(provider, env):
    return bool(env.get(PROVIDERS[provider]["key_env"]))


def route(bundle, env=None):
    """Pick a provider; local never falls back to remote."""
    bundle = bundle or {}
    env = os.environ if env is None else env
    tier = bundle.get("tier") or "cheap"
    if tier not in TIER_ENV:
        return {"verdict": "rejected",
                "reason": f"unknown tier {tier}",
                "dispatch": "NOT RUN", "findings": 0,
                "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    model_env = TIER_ENV[tier]
    want_local = bool(bundle.get("local")) or \
        bundle.get("provider") == "local"
    if want_local:
        if not _configured("local", env):
            return {"verdict": "not-run",
                    "reason": "local loopback requested but "
                              "not configured; never falls "
                              "back to remote",
                    "provider": "local", "tier": tier,
                    "model_env": model_env,
                    "dispatch": "NOT RUN", "findings": 0,
                    "proof": "NOT RUN",
                    "submit": "owner-decision-only"}
        return {"verdict": "routed", "provider": "local",
                "remote": False, "tier": tier,
                "model_env": model_env,
                "model_configured": bool(env.get(model_env)),
                "key_env": PROVIDERS["local"]["key_env"],
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    preferred = bundle.get("provider")
    order = ([preferred] if preferred in PROVIDERS else []) \
        + [p for p in DEFAULT_ORDER if p != preferred]
    for provider in order:
        if _configured(provider, env):
            return {"verdict": "routed", "provider": provider,
                    "remote": True, "tier": tier,
                    "model_env": model_env,
                    "model_configured": bool(env.get(model_env)),
                    "key_env": PROVIDERS[provider]["key_env"],
                    "findings": 0, "proof": "NOT RUN",
                    "submit": "owner-decision-only"}
    return {"verdict": "not-run",
            "reason": "no provider key configured by env name",
            "tier": tier, "model_env": model_env,
            "dispatch": "NOT RUN", "findings": 0,
            "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def dispatch(bundle, transport=None, env=None, ledger=None):
    """Reserve, call through injected transport, settle.

    Without a transport the call is NOT RUN; this module never
    dials a provider on its own. Unknown cost estimate stops
    dispatch before the transport is touched.
    """
    bundle = bundle or {}
    routed = route(bundle, env=env)
    if routed["verdict"] != "routed":
        return routed
    if transport is None:
        return {**routed, "verdict": "not-run",
                "reason": "no transport injected; live "
                          "provider call NOT RUN",
                "dispatch": "NOT RUN"}
    ledger = ledger or spend_ledger.SpendLedger(
        cap_cost=bundle.get("cap_cost"),
        cap_tokens=bundle.get("cap_tokens"),
        state=bundle.get("ledger_state"))
    reservation = ledger.reserve(
        bundle.get("est_cost"), bundle.get("est_tokens"),
        label=bundle.get("label") or "model-call",
        provider=routed["provider"])
    if reservation["verdict"] != "reserved":
        return {**routed, "verdict": "refused",
                "reason": reservation["reason"],
                "dispatch": "NOT RUN",
                "ledger_state": ledger.to_dict()}
    try:
        result = transport(routed, bundle)
    except Exception as exc:  # transport failure releases
        ledger.release(reservation["reservation_id"])
        return {**routed, "verdict": "transport-failed",
                "reason": str(exc)[:300],
                "dispatch": "released",
                "ledger_state": ledger.to_dict()}
    result = result if isinstance(result, dict) else {}
    settled = ledger.settle(
        reservation["reservation_id"],
        result.get("cost"), result.get("tokens"))
    return {**routed, "verdict": "dispatched",
            "result": result.get("output"),
            "settled": settled["row"],
            "per_provider": ledger.per_provider(),
            "ledger_state": ledger.to_dict(),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "route", "dispatch"])
    parser.add_argument("--bundle", required=True)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    fn = route if args.command == "route" else dispatch
    print(json.dumps(fn(bundle), indent=2, sort_keys=True,
                     default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
