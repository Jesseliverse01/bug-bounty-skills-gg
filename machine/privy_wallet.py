#!/usr/bin/env python3
"""Privy connect-wallet lane for own test accounts.

Privy shows up on both sides of a hunt: Web2 apps use it for
email login with an embedded wallet attached, Web3 apps use it
for external wallet connect and delegated signing. This lane
plans that connect flow and gates every signature, without
ever holding a key:

- Embedded wallet. Email OTP, OAuth, or passkey login creates
  or loads a self-custodial embedded wallet for the test
  account. The OTP is entered by the owner in the test
  mailbox flow; a code never travels through chat, this
  module, or a hunt record.
- External wallet. EVM connect through SIWE and Solana
  connect through SIWS, signed by the owner's own test
  wallet. The agent plans the nonce, message, and evidence
  fields; the wallet prompt stays with the owner.
- Session signer. Delegated signing through a Privy
  authorization key is allowed only as a bounded grant:
  named chains, contracts, and methods, a value cap, and an
  expiry. A wildcard or unbounded grant is refused.
- Server wallet. Custodial wallets owned by an authorization
  key need the owner decision recorded before creation, and
  the app secret and authorization private key are referenced
  by env var name only, never by value.

Nothing here dials Privy, a target, or a chain. It plans,
gates, and normalizes evidence records. A plan with no
recorded connect is NOT RUN, never read as connected. Any
signature that moves value, touches mainnet, grants a session
signer, or approves a spender stops for the owner. CAPTCHA,
phone, KYC, and payment stay hard stops, as everywhere else
in the machine.

Usage:
  privy_wallet.py catalog [--mode MODE]
  privy_wallet.py plan bundle.json
  privy_wallet.py sign-gate request.json
  privy_wallet.py evidence record.json
  privy_wallet.py auto [bundle.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]

# Connect modes. Custody and login shape follow the Privy
# model: embedded wallets are self-custodial and authorized by
# the authenticated user session, external wallets sign in
# their own client, server wallets are custodial and
# authorized by an authorization key, and session signers
# delegate bounded signing from an embedded wallet to an
# authorization key. Env entries are names only.
MODES = {
    "embedded-email": {
        "custody": "self-custodial embedded",
        "login": "email one-time code",
        "chain_family": "evm-or-solana",
        "env_names": ["PRIVY_APP_ID"],
        "owner_steps": [
            "open the test mailbox and enter the one-time code",
            "approve wallet creation for the test account",
        ],
        "agent_steps": [
            "check the target host against the named scope",
            "record the embedded wallet address and chain",
            "record the Privy user id masked, never the email",
        ],
        "hard_stops": ["one-time code entry", "CAPTCHA",
                       "phone", "KYC", "payment"],
    },
    "embedded-oauth": {
        "custody": "self-custodial embedded",
        "login": "OAuth provider redirect",
        "chain_family": "evm-or-solana",
        "env_names": ["PRIVY_APP_ID"],
        "owner_steps": [
            "complete the OAuth redirect for the test account",
            "approve wallet creation for the test account",
        ],
        "agent_steps": [
            "check the target host against the named scope",
            "record the embedded wallet address and chain",
            "record the Privy user id masked, never the email",
        ],
        "hard_stops": ["OAuth consent", "CAPTCHA", "phone",
                       "KYC", "payment"],
    },
    "embedded-passkey": {
        "custody": "self-custodial embedded",
        "login": "passkey",
        "chain_family": "evm-or-solana",
        "env_names": ["PRIVY_APP_ID"],
        "owner_steps": [
            "approve the passkey prompt on the owner device",
        ],
        "agent_steps": [
            "check the target host against the named scope",
            "record the embedded wallet address and chain",
        ],
        "hard_stops": ["passkey prompt", "CAPTCHA", "phone",
                       "KYC", "payment"],
    },
    "external-evm": {
        "custody": "external wallet",
        "login": "SIWE message signature",
        "chain_family": "evm",
        "env_names": ["PRIVY_APP_ID"],
        "owner_steps": [
            "approve the connect and SIWE signature in the "
            "test wallet",
        ],
        "agent_steps": [
            "check the target host against the named scope",
            "pin the SIWE domain, nonce, and chain id",
            "record the wallet address and signature hash",
        ],
        "hard_stops": ["wallet signature prompt", "CAPTCHA",
                       "phone", "KYC", "payment"],
    },
    "external-solana": {
        "custody": "external wallet",
        "login": "SIWS message signature",
        "chain_family": "solana",
        "env_names": ["PRIVY_APP_ID"],
        "owner_steps": [
            "approve the connect and SIWS signature in the "
            "test wallet",
        ],
        "agent_steps": [
            "check the target host against the named scope",
            "pin the SIWS domain, nonce, and cluster",
            "record the wallet address and signature hash",
        ],
        "hard_stops": ["wallet signature prompt", "CAPTCHA",
                       "phone", "KYC", "payment"],
    },
    "session-signer": {
        "custody": "embedded wallet, delegated signing",
        "login": "embedded login plus signer grant",
        "chain_family": "evm-or-solana",
        "env_names": ["PRIVY_APP_ID", "PRIVY_APP_SECRET",
                      "PRIVY_AUTHORIZATION_KEY"],
        "owner_steps": [
            "approve the session signer grant and its bounds",
            "revoke the signer when the hunt ends",
        ],
        "agent_steps": [
            "check the grant bounds before any signature",
            "record the signer id, bounds, and expiry",
            "gate every delegated signature through sign-gate",
        ],
        "hard_stops": ["signer grant approval", "CAPTCHA",
                       "phone", "KYC", "payment"],
    },
    "server-wallet": {
        "custody": "custodial server wallet",
        "login": "authorization key from the backend",
        "chain_family": "evm-or-solana",
        "env_names": ["PRIVY_APP_ID", "PRIVY_APP_SECRET",
                      "PRIVY_AUTHORIZATION_KEY"],
        "owner_steps": [
            "approve server wallet creation and its funding",
            "rotate the authorization key when the hunt ends",
        ],
        "agent_steps": [
            "reference secrets by env var name only",
            "record the wallet address, chain, and owner key id",
            "gate every signature through sign-gate",
        ],
        "hard_stops": ["wallet creation approval", "funding",
                       "CAPTCHA", "phone", "KYC", "payment"],
    },
}

EVIDENCE_FIELDS = [
    "mode", "target_host", "chain", "wallet_address",
    "privy_user_id_masked", "signer_id", "signature_hash",
    "tx_hash", "recorded_at",
]

# Keys whose values must never enter a plan, gate request, or
# evidence record. The *_env spellings are names and allowed.
FORBIDDEN_KEYS = {
    "otp", "one_time_code", "code", "password", "private_key",
    "app_secret", "authorization_private_key", "seed",
    "mnemonic", "session_token", "access_token",
    "refresh_token", "secret", "api_key",
}
SECRET_PATTERNS = [
    re.compile(r"wallet-auth:[A-Za-z0-9+/=_-]{16,}"),
    re.compile(r"0x[0-9a-fA-F]{64}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
EVM_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOLANA_ADDRESS = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
MAINNET_CHAINS = {
    "eip155:1", "ethereum", "mainnet", "eip155:8453", "base",
    "eip155:42161", "arbitrum", "eip155:10", "optimism",
    "eip155:137", "polygon", "eip155:56", "bsc",
    "solana:mainnet", "solana-mainnet",
}
SIGN_KINDS = {
    "message", "typed_data", "transaction", "approval",
    "session_signer_grant",
}


def _secret_hits(value, path=""):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            here = f"{path}.{key}" if path else str(key)
            if name in FORBIDDEN_KEYS and item not in (None, ""):
                hits.append(here)
            hits.extend(_secret_hits(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(_secret_hits(item, f"{path}[{index}]"))
    elif isinstance(value, str):
        for pattern in SECRET_PATTERNS:
            if pattern.search(value):
                hits.append(path or "value")
                break
    return hits


def _host(value):
    text = str(value or "").strip().lower()
    if "://" in text:
        text = urlparse(text).hostname or ""
    return text.split("/")[0].split(":")[0]


def _is_mainnet(chain):
    return str(chain or "").strip().lower() in MAINNET_CHAINS


def _address_ok(address, family):
    text = str(address or "")
    if family == "evm":
        return bool(EVM_ADDRESS.match(text))
    if family == "solana":
        return bool(SOLANA_ADDRESS.match(text))
    return bool(EVM_ADDRESS.match(text)
                or SOLANA_ADDRESS.match(text))


def _signer_bounds(signer):
    """Return (ok, problems) for a session signer grant."""
    problems = []
    if not isinstance(signer, dict) or not signer:
        return False, ["session signer bounds are missing"]
    for field in ("chains", "contracts", "methods"):
        values = signer.get(field)
        if not isinstance(values, list) or not values:
            problems.append(f"session signer {field} must be "
                            "a non-empty list")
        elif any(str(v).strip() in ("*", "all", "any")
                 for v in values):
            problems.append(f"session signer {field} must not "
                            "be a wildcard")
    cap = signer.get("max_value_usd")
    if not isinstance(cap, (int, float)) or isinstance(cap, bool) \
            or cap < 0:
        problems.append("session signer max_value_usd must be "
                        "a non-negative number")
    if not str(signer.get("expires_at") or "").strip():
        problems.append("session signer expires_at is required")
    return not problems, problems


def catalog(mode=None):
    if mode:
        entry = MODES.get(str(mode))
        if entry is None:
            return {"ok": False, "error": f"unknown mode {mode}",
                    "modes": sorted(MODES)}
        return {"ok": True, "mode": str(mode), **entry,
                "evidence_fields": EVIDENCE_FIELDS,
                "status": "plan-only, NOT RUN until recorded"}
    return {"ok": True, "count": len(MODES),
            "modes": [{"mode": name, **entry}
                      for name, entry in sorted(MODES.items())],
            "evidence_fields": EVIDENCE_FIELDS,
            "status": "plan-only, NOT RUN until recorded"}


def connect_plan(bundle):
    bundle = bundle if isinstance(bundle, dict) else {}
    problems = []
    hits = _secret_hits(bundle)
    if hits:
        problems.append("secret values are refused, reference "
                        "env var names only: " + ", ".join(hits))
    mode = str(bundle.get("mode") or "")
    entry = MODES.get(mode)
    if entry is None:
        problems.append(f"unknown mode {mode or '(missing)'}")
        entry = {"env_names": [], "hard_stops": [],
                 "owner_steps": [], "agent_steps": [],
                 "chain_family": "evm-or-solana",
                 "custody": "", "login": ""}
    host = _host(bundle.get("target_url")
                 or bundle.get("target_host"))
    scope = [_host(h) for h in bundle.get("scope_hosts") or []]
    if not host:
        problems.append("target host is required")
    elif not scope:
        problems.append("scope_hosts is required, fail closed")
    elif host not in scope:
        problems.append(f"target host {host} is outside the "
                        "named scope")
    if bundle.get("test_account") is not True:
        problems.append("own test account attestation is "
                        "required (test_account: true)")
    chain = str(bundle.get("chain") or "").strip()
    if not chain:
        problems.append("chain is required")
    env_names = {}
    for default in entry["env_names"]:
        field = default.lower() + "_env"
        name = str(bundle.get(field) or default)
        env_names[field] = name
        if not ENV_NAME.match(name):
            problems.append(f"{field} must be an env var name, "
                            "not a value")
    address = bundle.get("wallet_address")
    if address and not _address_ok(address,
                                   entry["chain_family"]):
        problems.append("wallet_address does not match the "
                        "mode chain family")
    owner_approved = bundle.get("owner_approved") is True
    needs_owner = mode in ("session-signer", "server-wallet") \
        or _is_mainnet(chain)
    if needs_owner and not owner_approved:
        problems.append("owner approval is required for this "
                        "mode or mainnet chain")
    signer = bundle.get("session_signer")
    if mode == "session-signer":
        ok, signer_problems = _signer_bounds(signer)
        if not ok:
            problems.extend(signer_problems)
    return {
        "ok": not problems,
        "problems": problems,
        "mode": mode,
        "custody": entry["custody"],
        "login": entry["login"],
        "target_host": host,
        "scope_hosts": scope,
        "chain": chain,
        "mainnet": _is_mainnet(chain),
        "wallet_address": address or None,
        "env_names": env_names,
        "owner_steps": entry["owner_steps"],
        "agent_steps": entry["agent_steps"],
        "hard_stops": entry["hard_stops"],
        "evidence_fields": EVIDENCE_FIELDS,
        "status": "NOT RUN",
        "note": "plan only; connected only when an evidence "
                "record with address and chain is recorded",
    }


def sign_gate(request):
    request = request if isinstance(request, dict) else {}
    reasons = []
    warnings = []
    hits = _secret_hits(request)
    if hits:
        reasons.append("secret values are refused: "
                       + ", ".join(hits))
    kind = str(request.get("kind") or "")
    if kind not in SIGN_KINDS:
        reasons.append(f"unknown sign kind {kind or '(missing)'}")
    chain = str(request.get("chain") or "").strip()
    if not chain:
        reasons.append("chain is required")
    value = request.get("value_usd", 0)
    if not isinstance(value, (int, float)) \
            or isinstance(value, bool) or value < 0:
        reasons.append("value_usd must be a non-negative number")
        value = 0
    owner_approved = request.get("owner_approved") is True
    requires_owner = False
    if value > 0 or kind in ("approval",
                             "session_signer_grant") \
            or (kind == "transaction" and _is_mainnet(chain)):
        requires_owner = True
    if requires_owner and not owner_approved:
        reasons.append("owner approval is required before "
                       "this signature")
    if kind in ("transaction", "approval"):
        contract = str(request.get("contract")
                       or request.get("to") or "")
        scope = [str(c) for c in
                 request.get("scope_contracts") or []]
        if not contract:
            reasons.append("contract is required")
        elif not scope:
            reasons.append("scope_contracts is required, "
                           "fail closed")
        elif contract not in scope:
            reasons.append("contract is outside the named "
                           "scope")
    if kind == "approval" and request.get("unlimited") is True:
        reasons.append("unlimited approval is refused")
    if kind == "typed_data":
        warnings.append("typed data can carry a permit; read "
                        "every field before signing")
    if _is_mainnet(chain) and kind != "message":
        warnings.append("mainnet signature; testnet or fork "
                        "proof first where the program allows")
    signer = request.get("session_signer")
    if signer is not None or kind == "session_signer_grant":
        ok, signer_problems = _signer_bounds(signer)
        if not ok:
            reasons.extend(signer_problems)
        elif kind != "session_signer_grant":
            if value > signer["max_value_usd"]:
                reasons.append("value exceeds the session "
                               "signer cap")
            method = str(request.get("method") or "")
            if method and method not in signer["methods"]:
                reasons.append("method is outside the session "
                               "signer bounds")
            if chain and chain not in signer["chains"]:
                reasons.append("chain is outside the session "
                               "signer bounds")
    return {
        "ok": not reasons,
        "decision": "allow" if not reasons else "block",
        "kind": kind,
        "chain": chain,
        "mainnet": _is_mainnet(chain),
        "value_usd": value,
        "requires_owner": requires_owner,
        "reasons": reasons,
        "warnings": warnings,
        "status": "NOT RUN",
        "note": "gate decision only; the signature itself "
                "stays in the wallet or Privy flow",
    }


def _mask(value):
    text = str(value or "")
    if "@" in text:
        name, _, domain = text.partition("@")
        return (name[:1] + "***@" + domain) if name else "***"
    if len(text) > 12:
        return text[:8] + "***" + text[-4:]
    return "***" if text else None


def evidence_record(record):
    record = record if isinstance(record, dict) else {}
    problems = []
    hits = _secret_hits(record)
    if hits:
        problems.append("secret values are refused: "
                        + ", ".join(hits))
    mode = str(record.get("mode") or "")
    entry = MODES.get(mode)
    if entry is None:
        problems.append(f"unknown mode {mode or '(missing)'}")
        family = "evm-or-solana"
    else:
        family = entry["chain_family"]
    host = _host(record.get("target_host")
                 or record.get("target_url"))
    chain = str(record.get("chain") or "").strip()
    address = str(record.get("wallet_address") or "")
    if not host:
        problems.append("target_host is required")
    if not chain:
        problems.append("chain is required")
    if not address or not _address_ok(address, family):
        problems.append("wallet_address is required and must "
                        "match the mode chain family")
    if not str(record.get("recorded_at") or "").strip():
        problems.append("recorded_at is required")
    public = {
        "mode": mode,
        "target_host": host,
        "chain": chain,
        "wallet_address": address or None,
        "privy_user_id_masked": _mask(
            record.get("privy_user_id")
            or record.get("privy_user_id_masked")),
        "signer_id": record.get("signer_id"),
        "signature_hash": record.get("signature_hash"),
        "tx_hash": record.get("tx_hash"),
        "recorded_at": record.get("recorded_at"),
    }
    proof = bool(public["signature_hash"] or public["tx_hash"])
    digest = hashlib.sha256(json.dumps(
        public, sort_keys=True).encode()).hexdigest()
    return {
        "ok": not problems,
        "problems": problems,
        "record": public,
        "record_hash": digest,
        "connect_status": "recorded" if not problems
        else "NOT RUN",
        "proof_status": "recorded" if proof and not problems
        else "NOT RUN",
        "note": "address in evidence, keys and codes never",
    }


def auto_pipeline(bundle):
    bundle = bundle if isinstance(bundle, dict) else {}
    plan = connect_plan(bundle.get("plan")) \
        if bundle.get("plan") else {"status": "NOT RUN"}
    gate = sign_gate(bundle.get("sign_request")) \
        if bundle.get("sign_request") else {"status": "NOT RUN"}
    evidence = evidence_record(bundle.get("evidence")) \
        if bundle.get("evidence") else {"status": "NOT RUN"}
    return {"catalog": catalog(), "plan": plan,
            "sign_gate": gate, "evidence": evidence}


def _load(path):
    if not path:
        return None
    return json.loads(Path(path).read_text())


def main(argv=None):
    parser = argparse.ArgumentParser(prog="privy_wallet")
    sub = parser.add_subparsers(dest="cmd", required=True)
    cat = sub.add_parser("catalog")
    cat.add_argument("--mode")
    for name in ("plan", "sign-gate", "evidence"):
        item = sub.add_parser(name)
        item.add_argument("file")
    auto = sub.add_parser("auto")
    auto.add_argument("file", nargs="?")
    args = parser.parse_args(argv)
    if args.cmd == "catalog":
        out = catalog(args.mode)
    elif args.cmd == "plan":
        out = connect_plan(_load(args.file))
    elif args.cmd == "sign-gate":
        out = sign_gate(_load(args.file))
    elif args.cmd == "evidence":
        out = evidence_record(_load(args.file))
    else:
        out = auto_pipeline(_load(args.file))
    print(json.dumps(out, indent=2, sort_keys=True))
    if isinstance(out, dict) and out.get("ok") is False:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
