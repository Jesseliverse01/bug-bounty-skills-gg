#!/usr/bin/env python3
"""Hypothesis engine: rank Critical/High candidates from surface facts.

Input is a JSON file describing what recon found. It never touches a
target. Each surface item is matched against a fixed rule table, scored
on eight deterministic components, and emitted with a test plan, a
negative control, kill criteria, and skill/tool routing hints.

Surface JSON shape (all fields optional except a name-ish field):

  {"assets": [item, ...], "facts": [item, ...]}   or a bare list

Item fields the engine reads:
  id, name/title, kind (endpoint, contract, function, flow, ...),
  target/url/address, auth (none, user, admin, owner, ...),
  roles (list), value_at_risk (number in USD-ish units, or a label
  such as "critical"/"high"/"medium"/"low"),
  state_complexity (number 0-10 or label), freshness_days or
  last_seen_days (number), forgotten (bool), signals/tags/classes
  (list of strings), notes/detail (free text, keyword matched),
  chain_potential, dupe_risk, effort_hours or effort (label/number),
  code/source/snippet (optional source text) and language
  (python/javascript; guessed from the snippet when absent).

When code is present, a light structural pass runs next to the
keyword matching: a real AST walk for Python, structural regexes
for JavaScript. It looks at call-graph shape and at how close a
state write sits to an auth check inside the same function. The
result is a bounded score adjustment with recorded reasons, never
a finding on its own. No code means no adjustment, so old surfaces
rank exactly as before.

Usage:
  hypothesis.py rank surface.json
  hypothesis.py rank surface.json --json --top 10 --out hypotheses.json
  hypothesis.py rank surface.json --format md --out HYPOTHESES.md
  hypothesis.py self-test

Exit codes: 0 ok, 2 bad input. Stdlib only, no network.
"""

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import dupe_predict
except Exception:  # semantic dupe is an enhancement, not a hard dep
    dupe_predict = None
try:
    import bug_map
except Exception:
    bug_map = None
try:
    import outcome_ledger
except Exception:  # feedback loop is an enhancement, not a hard dep
    outcome_ledger = None
import sys
from pathlib import Path

# rule: (class id, title, keywords, payable tier 0-10, skills, tools,
#        test plan steps, negative control, kill criteria)
RULES = [
    ("broken-access-control", "Broken access control / IDOR",
     ("invoice", "order id", "object id", "tenant", "owner check",
      "account id", "user id", "document", "export", "idor", "bola"),
     9, ["idor", "broken-access-control"], ["machine/idor.py", "machine/apimap.py"],
     ["Replay the object reference as a second account you own",
      "Replay with no auth and with a lower role",
      "Diff status, body size, and owner fields across the three runs"],
     "Own object returns 200, foreign object returns 403 or 404, "
     "logged-out request returns 401",
     "Foreign object is refused for every role pair tried, or the data "
     "returned is public by design"),
    ("auth-bypass", "Authentication or session boundary bypass",
     ("login", "session", "password reset", "otp", "mfa", "oauth",
      "sso", "token", "jwt", "invite", "magic link"),
     10, ["auth-session-manager", "authentication-testing"],
     ["machine/scopeguard.py"],
     ["Walk the flow with a fresh account you own and record each step",
      "Replay tokens across accounts and after logout or reset",
      "Try step skipping: call the final step without the middle ones"],
     "Token from account A is rejected on account B, and a used or "
     "expired token stays rejected",
     "Every replay and skip attempt is rejected server-side with the "
     "same error as a garbage token"),
    ("payment-logic", "Payment, balance, or pricing logic flaw",
     ("checkout", "coupon", "discount", "price", "balance", "credit",
      "refund", "billing", "payment", "invoice total", "gift card"),
     10, ["business-logic", "payment-testing"], ["machine/race.py"],
     ["Buy or redeem with tampered amount, quantity, and currency fields",
      "Apply the same coupon or credit twice, then in parallel",
      "Check the ledger after: charged amount versus credited amount"],
     "Tampered amounts are recomputed server-side and the ledger "
     "matches the real price",
     "Server recomputes every amount and double redemption is refused "
     "both serially and in parallel"),
    ("race-condition", "Race condition on a limited action",
     ("redeem", "claim", "withdraw", "limit", "quota", "once",
      "rate limit", "vote", "like", "transfer"),
     8, ["race-conditions"], ["machine/race.py"],
     ["Fire parallel copies of the limited action from one account",
      "Count successes against the stated limit",
      "Repeat with a fresh account to rule out a one-off"],
     "Exactly the allowed number of parallel requests succeeds and "
     "the rest are refused",
     "Parallel burst never exceeds the limit across three runs"),
    ("ssrf", "Server-side request forgery to internal services",
     ("webhook", "fetch url", "import url", "callback", "proxy",
      "preview", "avatar url", "ssrf", "url parameter"),
     9, ["ssrf"], ["machine/interactsh-poll.py"],
     ["Point the fetcher at your own callback domain first",
      "Then try loopback and link-local shapes the scope allows testing",
      "Record whether response body, timing, or only DNS comes back"],
     "External callback fires but internal addresses are refused or "
     "return nothing usable",
     "Only a DNS callback with no internal reach and no data back; "
     "that stays a kill-list item on its own"),
    ("rce-upload", "Remote code execution via upload or deserialization",
     ("upload", "file import", "deserialize", "template", "xml",
      "archive", "zip", "plugin", "webhook script"),
     10, ["file-upload", "rce"], ["machine/evidence.py"],
     ["Upload inert marker files with swapped extensions and types",
      "Check where the file lands and whether it is served back",
      "Try path traversal in the stored filename"],
     "Marker file is stored inert, served as download, and never "
     "executed or rendered as code",
     "Uploads are re-encoded or sandboxed and no stored file is "
     "reachable as code"),
    ("injection", "Injection into query, command, or template",
     ("search", "filter", "sort", "query", "report builder",
      "export csv", "graphql", "sqli"),
     9, ["injection-testing"], ["machine/apimap.py"],
     ["Send boolean and timing probes on one parameter at a time",
      "Compare true/false responses byte for byte",
      "Confirm with a second parameter before claiming anything"],
     "True and false probes return identical responses and timing",
     "No differential response on any parameter after boolean, "
     "error, and timing probes"),
    ("stored-xss-admin", "Stored XSS reaching a privileged viewer",
     ("admin panel", "support ticket", "moderation", "profile name",
      "comment", "stored xss", "rich text"),
     8, ["xss"], ["machine/interactsh-poll.py"],
     ["Store an inert marker in the field a privileged role views",
      "View it as the lower role first, then check rendering context",
      "Confirm the marker survives encoding on the privileged page"],
     "Marker renders as text in every viewer, including privileged ones",
     "Output encoding holds in all viewers; self-XSS alone is "
     "kill-list and gets dropped"),
    ("web3-reentrancy", "Reentrancy or callback ordering in a vault",
     ("withdraw", "external call", "callback", "erc777", "erc721",
      "hook", "reentrancy", "claim rewards"),
     10, ["smart-contract-audit", "reentrancy"],
     ["machine/web3/analyze.sh", "foundry invariant tests"],
     ["Fork-test withdraw with a receiver that re-enters once",
      "Check balance accounting before and after the callback",
      "Try read-only reentrancy against any price or share reader"],
     "Re-entrant call reverts or sees already-updated balances, and "
     "the fork test extracts nothing extra",
     "State updates land before external calls and the guard holds "
     "under the fork test"),
    ("web3-oracle", "Oracle or price manipulation",
     ("oracle", "price feed", "twap", "spot price", "amm pool",
      "liquidation", "collateral factor"),
     10, ["oracle-manipulation", "defi-audit"],
     ["machine/web3/analyze.sh", "foundry fork tests"],
     ["Read how the price is sampled: spot, TWAP window, heartbeat",
      "Fork-test a same-block price move against borrow or liquidation",
      "Check stale-price and sequencer-down handling"],
     "Same-block price move cannot change borrow power or trigger a "
     "profitable liquidation in the fork test",
     "TWAP window, deviation bounds, and staleness checks block the "
     "manipulation at realistic capital"),
    ("web3-access-control", "Contract access control or upgrade flaw",
     ("onlyowner", "proxy", "upgrade", "initialize", "admin function",
      "timelock", "multisig", "pause", "mint"),
     10, ["smart-contract-audit", "access-control"],
     ["machine/web3/analyze.sh"],
     ["List every privileged function and who can call it on-chain",
      "Try initialize and upgrade paths from a fresh address on a fork",
      "Check whether the proxy admin and implementation agree"],
     "Privileged calls from a fresh address revert on the fork",
     "Every privileged path checks the caller and initialization is "
     "locked"),
    ("web3-accounting", "Share, accounting, or rounding desync",
     ("vault", "shares", "deposit", "redeem shares", "exchange rate",
      "rounding", "fee accrual", "totalassets"),
     9, ["lending-accounting-desync", "defi-audit"],
     ["machine/web3/properties/", "foundry invariant tests"],
     ["Model deposit and redeem round trips at tiny and huge sizes",
      "Donate directly to the vault and watch the share price",
      "Invariant-test that total claims never exceed total assets"],
     "Round trips return at most what went in, donation included",
     "Share price cannot be inflated profitably and invariants hold "
     "under fuzzing"),
    ("web3-signature", "Signature replay or permit misuse",
     ("permit", "signature", "ecrecover", "nonce", "meta-transaction",
      "gasless", "eip-712", "domain separator"),
     9, ["signature-testing", "smart-contract-audit"],
     ["machine/web3/analyze.sh"],
     ["Replay a valid signature on a fork: same chain, then cross-chain id",
      "Check nonce consumption and deadline enforcement",
      "Try malleable s values and missing domain fields"],
     "Replay reverts on nonce, chain id, and deadline checks",
     "Domain separator, nonce, and deadline all bind the signature"),
    ("web3-flashloan", "Flash-loan amplified logic flaw",
     ("flash loan", "flashloan", "governance vote", "snapshot",
      "quadratic", "reward distribution", "airdrop claim"),
     9, ["flash-loan", "defi-audit"], ["foundry fork tests"],
     ["Check whether balances or votes are read in the same block",
      "Fork-test borrow, act, repay inside one transaction",
      "Measure profit after fees at realistic liquidity"],
     "Snapshot or lock period makes same-block balance useless",
     "Same-block capital changes no outcome that pays out"),
    ("identity-credential-reach", "Non-human identity or secret reachability chain",
     ("service account", "workload identity", "api key", "secret", "credential",
      "pod", "kubernetes", "metadata", "oidc", "impersonation", "firebase"),
     10, ["unbound-hunting-non-human-identity-and-secret-reachability",
          "unbound-mapping-pod-to-cloud-credential-reach",
          "unbound-mapping-service-account-impersonation-chains",
          "authorized-credential-exposure"],
     ["machine/scopeguard.py", "machine/evidence.py"],
     ["Map which principal can reach the credential without reading its value",
      "Prove whether the identity is live with the narrowest allowed check",
      "Trace what the identity can reach next across cloud, CI, and data stores"],
     "Only the owning workload can reach the credential and it grants no wider boundary",
     "Credential is stale, unreachable by a lower principal, or scoped to the same boundary"),
    ("ai-agent-permission", "AI agent permission or indirect prompt injection chain",
     ("ai agent", "llm", "mcp", "prompt injection", "rag", "tool call",
      "multi-agent", "chatbot", "copilot"),
     9, ["unbound-auditing-ai-agent-permissions",
         "unbound-testing-agents-for-indirect-prompt-injection",
         "unbound-red-teaming-multi-agent-systems",
         "securing-agentic-ai-tool-invocation"],
     ["machine/evidence.py"],
     ["Inventory tools, credentials, and data the agent can reach",
      "Plant indirect instructions in content the agent reads",
      "Check whether tool calls stay inside the user's authority"],
     "Injected content is treated as data and tool calls need user authority",
     "Agent cannot reach sensitive tools or data beyond the requesting user"),
    ("supply-chain-reachability", "Dependency or supply-chain flaw with reachable impact",
     ("dependency", "package", "ci/cd", "github actions", "build", "artifact",
      "sbom", "cve", "supply chain", "oidc"),
     9, ["unbound-adjudicating-dependency-cve-reachability",
         "unbound-hunting-supply-chain-risks",
         "unbound-auditing-cicd-oidc-trust"],
     ["machine/manifest.py", "gitleaks --redact"],
     ["Check whether the vulnerable code path is reachable in the shipped artifact",
      "Trace build identity and artifact provenance into production",
      "Confirm exploit preconditions against the pinned version"],
     "Vulnerable code is not shipped or not reachable with attacker input",
     "CVE is present only in dev tooling or an unreachable transitive path"),
    ("mobile-backend-trust", "Mobile backend trusts the app instead of the user",
     ("firebase", "firestore", "mobile backend", "android app", "ios app",
      "supabase", "mobile api"),
     9, ["unbound-auditing-mobile-backend-and-firebase-exposure",
         "mobile-deep-audit", "mobile-mastg-checklist"],
     ["machine/idor.py", "machine/apimap.py"],
     ["Replay backend reads and writes as a second account you own",
      "Check rules for owner, tenant, and role checks server-side",
      "Look for service keys or admin paths shipped in the app"],
     "Backend rules refuse foreign records and privileged writes",
     "Client checks are backed by server rules for every object and role"),
    ("deployment-config", "Deployment or configuration census flaw",
     ("deployment", "initializer", "proxy admin", "config", "timelock",
      "multisig signer", "ownership", "implementation address",
      "chain id", "environment variable", "feature flag"),
     10, ["deployment-config-audit", "bytecode-reverse"],
     ["machine/manifest.py", "machine/web3/analyze.sh"],
     ["Census every privileged address, initializer, and config value on-chain",
      "Diff deployed bytecode and config against the audited commit",
      "Check who can change each value, how fast, and with what delay"],
     "Deployed code matches the audited source and every privileged "
     "value sits behind the documented timelock or multisig",
     "Config matches source, ownership is locked down, and changes "
     "need the documented delay"),
    ("solana-anchor", "Solana Anchor account, PDA, or CPI flaw",
     ("solana", "anchor", "pda", "cpi", "spl token", "token-2022",
      "remaining accounts", "sysvar"),
     10, ["solana-anchor-deep"], ["trident", "crucible", "litesvm"],
     ["List every account constraint: owner, signer, discriminator, seeds, bump",
      "Try account substitution, type cosplay, and init_if_needed reinit",
      "Trace CPI targets and signer propagation, remaining accounts included"],
     "Substituted or cosplayed accounts are rejected and CPI only "
     "reaches the pinned program id",
     "Constraints reject every substitution and invariants hold "
     "under sequence fuzzing"),
    ("l2-rollup", "L2 sequencer, bridge, or proof-system flaw",
     ("rollup", "sequencer", "l2", "optimistic", "validity proof",
      "fraud proof", "withdrawal delay", "forced inclusion",
      "data availability", "batcher", "proposer"),
     10, ["l2-rollup-security", "web3-cross-chain-bridge"],
     ["machine/manifest.py", "foundry fork tests"],
     ["Map who can sequence, propose, prove, and finalize, and their bonds",
      "Test forced inclusion and withdrawal paths with the sequencer down",
      "Check proof verification binds chain id, batch, and state root"],
     "A halted or malicious sequencer cannot steal, censor forever, "
     "or finalize an invalid state",
     "Forced inclusion works, proofs bind every domain field, and "
     "withdrawals need a valid finalized state"),
    ("uniswap-v4-hooks", "Uniswap v4 hook callback or delta accounting flaw",
     ("uniswap v4", "hook", "poolmanager", "before swap", "after swap",
      "delta", "unlock callback", "hook fee"),
     9, ["uniswap-v4-hooks", "lending-accounting-desync"],
     ["foundry invariant tests", "machine/web3/properties/"],
     ["Check hook permission flags in the address match implemented callbacks",
      "Invariant-test that deltas settle to zero across swap and liquidity paths",
      "Try reentering through unlock and hook callbacks mid-settlement"],
     "Every path settles deltas to zero and callbacks cannot move "
     "funds outside the pool accounting",
     "Delta accounting is conserved under fuzzing and hook flags "
     "match the code"),
    ("move-aptos-sui", "Move capability, object, or resource flaw",
     ("aptos", "sui", "move", "capability", "witness", "resource account",
      "fungible asset", "shared object"),
     9, ["move-aptos-sui-deep", "move-language-audit",
         "sui-move-security"],
     ["move prover", "machine/manifest.py"],
     ["Trace capability and witness flow: who can mint, hold, and drop them",
      "Check object ownership, transfer policy, and shared-object entry points",
      "Compare fungible-asset and legacy coin paths for the same value"],
     "Capabilities never leak to a lower principal and object "
     "transfers enforce the stated policy",
     "Witness flow is closed and both asset paths conserve value"),
    ("consensus-crypto", "Consensus client or crypto implementation flaw",
     ("consensus", "bls", "validator", "ibc", "gossip", "mempool",
      "threshold signature", "mpc", "ecdsa nonce", "hash to curve"),
     10, ["consensus-crypto-implementation", "zk-circuit-audit"],
     ["differential fuzzing", "machine/evidence.py"],
     ["Check subgroup, rogue-key, and proof-of-possession validation",
      "Diff two client implementations on the same gossip and block inputs",
      "Look for nonce reuse, biased randomness, and missing zeroization"],
     "Invalid keys and signatures are rejected and both clients "
     "agree on every fuzzed input",
     "Validation is complete and differential fuzzing finds no "
     "divergence"),
    ("browser-wallet-extension", "Browser wallet or extension trust flaw",
     ("wallet extension", "browser extension", "metamask snap", "snap",
      "postmessage", "provider injection", "content script", "mxss"),
     9, ["browser-wallet-extension", "cbh-hunt-dom"],
     ["machine/interactsh-poll.py", "machine/evidence.py"],
     ["Map provider injection and postMessage origins page by page",
      "Try mXSS and sanitizer config bypasses in rendered fields",
      "Check snap and extension permissions against what the UI promises"],
     "Cross-origin messages are refused and rendered content stays inert",
     "Origin checks hold and no page can reach wallet authority "
     "without explicit approval"),
    ("soroban-stylus-fhe", "Soroban, Stylus, or FHE authorization flaw",
     ("soroban", "stellar", "stylus", "fhe", "fhevm", "confidential token",
      "sep-41", "require_auth"),
     10, ["soroban-stylus-fhe", "zk-circuit-audit"],
     ["machine/manifest.py", "foundry fork tests"],
     ["Check require_auth binds arguments, not just invocation",
      "Trace storage TTL, archival, and restore paths for authority state",
      "Verify confidential proofs bind sender, recipient, amount, nonce"],
     "Changed arguments fail authorization and expired entries "
     "cannot revive stale authority",
     "Auth binds every field, TTL cannot grief value, and ACL "
     "follows ownership exactly"),
]

LABELS = {"critical": 10, "very high": 9, "high": 8, "medium": 5,
          "moderate": 5, "low": 2, "none": 0, "unknown": 4}
AUTH_BOUNDARY = {"none": 10, "public": 10, "unauthenticated": 10,
                 "user": 8, "member": 8, "authenticated": 7,
                 "merchant": 7, "support": 6, "admin": 4, "owner": 3,
                 "multisig": 3, "timelock": 3}
WEIGHTS = {"value_at_risk": 0.22, "auth_boundary": 0.16,
           "state_complexity": 0.12, "freshness": 0.10,
           "payable_class": 0.18, "chain_potential": 0.10,
           "dupe_risk_inverse": 0.06, "effort_inverse": 0.06}


def _num(value, default):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        key = value.strip().lower()
        if key in LABELS:
            return float(LABELS[key])
        try:
            return float(key.replace("$", "").replace(",", ""))
        except ValueError:
            return default
    return default


def _clamp(x, lo=0.0, hi=10.0):
    return max(lo, min(hi, x))


def value_score(item):
    raw = item.get("value_at_risk", item.get("value", "unknown"))
    if isinstance(raw, str) and raw.strip().lower() in LABELS:
        return _clamp(_num(raw, 4))
    amount = _num(raw, -1)
    if amount < 0:
        return 4.0
    # log-ish buckets so $500 and $5,000,000 do not score the same
    for limit, score in ((100, 2), (1_000, 4), (10_000, 6),
                         (100_000, 8), (1_000_000, 9)):
        if amount < limit:
            return float(score)
    return 10.0


def boundary_score(item):
    auth = str(item.get("auth", "")).strip().lower()
    if auth in AUTH_BOUNDARY:
        base = AUTH_BOUNDARY[auth]
    elif auth:
        base = 6
    else:
        base = 6
    roles = item.get("roles") or []
    if isinstance(roles, list) and len(roles) >= 3:
        base += 1  # more role pairs, more boundary to get wrong
    return _clamp(base)


def freshness_score(item):
    if item.get("forgotten") is True:
        return 9.0
    days = _num(item.get("freshness_days",
                         item.get("last_seen_days", -1)), -1)
    if days < 0:
        return 4.0
    if days <= 14:
        return 9.0   # brand new surface, least reviewed
    if days <= 90:
        return 6.0
    if days <= 365:
        return 4.0
    return 8.0       # old and forgotten corners pay too


def effort_score(item):
    hours = _num(item.get("effort_hours", -1), -1)
    if hours >= 0:
        if hours <= 1:
            return 2.0
        if hours <= 4:
            return 4.0
        if hours <= 12:
            return 6.0
        return 9.0
    return _clamp(_num(item.get("effort", "medium"), 5))


def item_text(item):
    parts = [str(item.get(k, "")) for k in
             ("name", "title", "kind", "target", "url", "notes",
              "detail", "description")]
    for key in ("signals", "tags", "classes", "roles"):
        value = item.get(key) or []
        if isinstance(value, list):
            parts.extend(str(v) for v in value)
        elif value:
            parts.append(str(value))
    return " ".join(parts).lower()


def match_rules(item):
    text = item_text(item)
    explicit = {str(c).strip().lower()
                for c in (item.get("classes") or []) if str(c).strip()}
    matched = []
    for rule in RULES:
        class_id, _title, keywords = rule[0], rule[1], rule[2]
        if class_id in explicit or any(k in text for k in keywords):
            matched.append(rule)
    return matched


# Dupe prediction runs before deep work, not after validation. An
# explicit dupe_risk wins; otherwise signals that a pattern is known
# push the estimate up, and fresh or forked-but-changed surface
# pushes it down.
DUPE_UP = (("known pattern", 3), ("disclosed", 3), ("audited", 2),
           ("fork of", 2), ("common class", 2), ("scanner finding", 2),
           ("template", 1), ("popular", 1))
DUPE_DOWN = (("new feature", -2), ("recently changed", -2),
             ("custom logic", -2), ("incident", -1),
             ("forgotten", -1), ("niche", -1))


_SEMANTIC_CACHE = {}


def semantic_dupe(item):
    """Nearest known patterns for this surface, or None.

    Queries the cached local semantic index (dupe index plus repo
    skill full text) once per distinct surface text per process.
    Failure to load the corpus degrades to signal-only scoring with
    the reason recorded, never a crash mid-rank.
    """
    if dupe_predict is None:
        return None
    text = item_text(item)
    key = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if key not in _SEMANTIC_CACHE:
        try:
            result = dupe_predict.predict(
                text, index=dupe_predict.default_index(), top=3)
            _SEMANTIC_CACHE[key] = result
        except Exception:
            _SEMANTIC_CACHE[key] = None
    return _SEMANTIC_CACHE[key]


def dupe_risk_estimate(item):
    """Return (risk 0-10, reasons, neighbours).

    Explicit dupe_risk overrides everything. Otherwise signal
    heuristics and the semantic neighbour score blend 55/45 with
    the signal score as a floor, so a
    fresh surface in a famous class still ranks below a known
    pattern, and a paraphrased known pattern cannot hide behind
    fresh wording.
    """
    if item.get("dupe_risk") is not None:
        return (_clamp(_num(item["dupe_risk"], 5)),
                ["explicit dupe_risk"], [])
    text = item_text(item)
    risk, reasons = 5.0, []
    for needle, delta in DUPE_UP + DUPE_DOWN:
        if needle in text:
            risk += delta
            reasons.append(f"{needle} ({delta:+d})")
    if item.get("forgotten") is True:
        risk -= 1
        reasons.append("forgotten surface (-1)")
    signal_risk = _clamp(risk)
    semantic = semantic_dupe(item)
    if not semantic or not semantic.get("neighbours"):
        return (signal_risk,
                reasons or ["no dupe signals, neutral prior"], [])
    top = semantic["neighbours"][0]
    semantic_risk = _clamp(semantic["top_score"] * 10)
    # Semantic evidence only raises risk: a sparse surface query
    # scoring low against the corpus is absence of evidence, not
    # evidence the pattern is fresh.
    blended = max(signal_risk,
                  _clamp(0.55 * signal_risk + 0.45 * semantic_risk))
    reasons.append(
        f"semantic neighbour {top['id']} score "
        f"{semantic['top_score']} ({semantic['band']}; "
        f"{top['reason']})")
    return blended, reasons, semantic["neighbours"]


# ------------------------------------------------------ structure pass
# Light structural signals from an optional code snippet. This is a
# triage nudge, not analysis: it cannot see across files, resolve
# imports, or tell a real guard from a function that merely has
# "check" in its name. Every point it moves carries a reason string
# so a human can disagree with it in the open.
AUTH_CALL_HINTS = ("require", "check", "verify", "authorize",
                   "permission", "is_owner", "only_owner", "onlyowner",
                   "authenticate", "guard", "assert_caller",
                   "msg.sender", "req.user", "current_user")
WRITE_CALL_HINTS = ("save", "update", "insert", "delete", "remove",
                    "transfer", "mint", "burn", "withdraw", "set_",
                    "write", "commit", "push", "store")
EXTERNAL_CALL_HINTS = ("call", "fetch", "request", "send", "transfer",
                       "callback", "invoke", "http", "axios")


def _hint_hit(name, hints):
    lowered = name.lower()
    return any(h in lowered for h in hints)


def _analyze_python(code):
    """AST walk. Returns (delta, reasons, signals) or None on parse fail."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    delta, reasons = 0.0, []
    functions = [n for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    call_edges = {}
    for fn in functions:
        calls, writes, auth_lines, write_lines = [], [], [], []
        external_lines = []
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                if name:
                    calls.append(name)
                    if _hint_hit(name, AUTH_CALL_HINTS):
                        auth_lines.append(node.lineno)
                    if _hint_hit(name, WRITE_CALL_HINTS):
                        writes.append(name)
                        write_lines.append(node.lineno)
                    if _hint_hit(name, EXTERNAL_CALL_HINTS):
                        external_lines.append(node.lineno)
            elif isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) \
                    else [node.target]
                if any(isinstance(t, (ast.Attribute, ast.Subscript))
                       for t in targets):
                    writes.append("attribute/subscript assignment")
                    write_lines.append(node.lineno)
            elif isinstance(node, ast.Compare):
                text = ast.dump(node).lower()
                if "owner" in text or "sender" in text or "user" in text:
                    auth_lines.append(node.lineno)
        call_edges[fn.name] = sorted(set(calls))
        if writes and not auth_lines:
            delta += 4
            reasons.append(
                f"{fn.name}: state write ({writes[0]}) with no auth "
                "check in the same function (+4)")
        elif writes and auth_lines:
            nearest = min(abs(w - a) for w in write_lines
                          for a in auth_lines)
            if nearest <= 5:
                delta -= 3
                reasons.append(
                    f"{fn.name}: auth check sits {nearest} line(s) "
                    "from the state write (-3)")
            else:
                delta += 1
                reasons.append(
                    f"{fn.name}: auth check is {nearest} lines from "
                    "the state write; proximity is weak (+1)")
        if external_lines and write_lines and \
                min(external_lines) < max(write_lines):
            delta += 3
            reasons.append(
                f"{fn.name}: external call before the last state "
                "write; check call ordering (+3)")
        if fn.name in calls:
            delta += 1
            reasons.append(f"{fn.name}: recursive self-call (+1)")
    fan_out = max((len(v) for v in call_edges.values()), default=0)
    if fan_out >= 8:
        delta += 1
        reasons.append(f"call graph fan-out {fan_out} in one "
                       "function (+1)")
    signals = {"language": "python", "functions": len(functions),
               "call_edges": call_edges, "max_fan_out": fan_out}
    return delta, reasons, signals


_JS_FUNCTION = re.compile(
    r"(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*"
    r"(?:async\s*)?\([^)]*\)\s*=>|(\w+)\s*\([^)]*\)\s*\{|"
    r"(?:async\s*)?\([^)]*\)\s*=>\s*\{)")
_JS_CALL = re.compile(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(")
_JS_WRITE = re.compile(
    r"\.(save|update|insert|delete|remove|push|set)\s*\(|"
    r"\b(balance|total|owner|state|amount)\w*\s*[-+*/]?=(?!=)")
_JS_AUTH = re.compile(
    r"require\w*|check\w*|verify\w*|authorize\w*|permission|"
    r"isOwner|onlyOwner|req\.user|currentUser|authenticate\w*|guard\w*",
    re.IGNORECASE)
_JS_EXTERNAL = re.compile(
    r"\bfetch\s*\(|axios\.|http\.|request\s*\(|\.transfer\s*\(|"
    r"\.send\s*\(|callback\s*\(", re.IGNORECASE)
_JS_ROUTE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete)\s*\(([^)]*)\)")


def _analyze_javascript(code):
    """Structural regex pass over JS/TS-ish snippets. Line based."""
    lines = code.splitlines()
    delta, reasons = 0.0, []
    # Split into rough function bodies by brace depth from each match.
    starts = []
    for match in _JS_FUNCTION.finditer(code):
        name = next((g for g in match.groups() if g), "handler")
        if name not in ("if", "for", "while", "switch", "catch"):
            starts.append((match.start(), name))
    call_edges = {}
    for idx, (start, name) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(code)
        body = code[start:end]
        body_lines = body.splitlines()
        calls = sorted({c.split(".")[-1]
                        for c in _JS_CALL.findall(body)})
        call_edges[name] = calls
        write_lines = [i for i, ln in enumerate(body_lines)
                       if _JS_WRITE.search(ln)]
        auth_lines = [i for i, ln in enumerate(body_lines)
                      if _JS_AUTH.search(ln)]
        external_lines = [i for i, ln in enumerate(body_lines)
                          if _JS_EXTERNAL.search(ln)]
        if write_lines and not auth_lines:
            delta += 4
            reasons.append(
                f"{name}: state write with no auth check in the "
                "same function body (+4)")
        elif write_lines and auth_lines:
            nearest = min(abs(w - a) for w in write_lines
                          for a in auth_lines)
            if nearest <= 5:
                delta -= 3
                reasons.append(
                    f"{name}: auth check sits {nearest} line(s) from "
                    "the state write (-3)")
            else:
                delta += 1
                reasons.append(
                    f"{name}: auth check is {nearest} lines from "
                    "the state write; proximity is weak (+1)")
        if external_lines and write_lines and \
                min(external_lines) < max(write_lines):
            delta += 3
            reasons.append(
                f"{name}: external call before the last state "
                "write; check call ordering (+3)")
        if name in calls:
            delta += 1
            reasons.append(f"{name}: recursive self-call (+1)")
    for match in _JS_ROUTE.finditer(code):
        args = match.group(2)
        if not _JS_AUTH.search(args) and "requireLogin" not in args:
            delta += 2
            reasons.append(
                f"route {match.group(1).upper()} handler lists no "
                "auth middleware in its arguments (+2)")
            break
    fan_out = max((len(v) for v in call_edges.values()), default=0)
    if fan_out >= 8:
        delta += 1
        reasons.append(f"call graph fan-out {fan_out} in one "
                       "function (+1)")
    signals = {"language": "javascript", "functions": len(starts),
               "call_edges": call_edges, "max_fan_out": fan_out,
               "lines": len(lines)}
    return delta, reasons, signals


def structure_analysis(item):
    """Return {delta, reasons, signals} for an item's code, if any.

    Delta is bounded to [-6, +10] on the 0-100 score scale. Items
    without code, or with code that parses as neither language,
    get a zero delta and an honest reason.
    """
    code = ""
    for key in ("code", "source", "snippet"):
        if isinstance(item.get(key), str) and item[key].strip():
            code = item[key]
            break
    if not code:
        return {"delta": 0.0, "reasons": [], "signals": {}}
    language = str(item.get("language", "")).strip().lower()
    result = None
    if language in ("python", "py"):
        result = _analyze_python(code)
    elif language in ("javascript", "js", "typescript", "ts",
                      "solidity", "sol"):
        result = _analyze_javascript(code)
    else:
        result = _analyze_python(code)
        if result is None or not result[2].get("functions"):
            result = _analyze_javascript(code)
    if result is None:
        return {"delta": 0.0,
                "reasons": ["code present but unparseable; "
                            "no structural adjustment"],
                "signals": {}}
    delta, reasons, signals = result
    bounded = max(-6.0, min(10.0, delta))
    if bounded != delta:
        reasons.append(f"structural delta bounded to {bounded:+.0f}")
    return {"delta": bounded, "reasons": reasons, "signals": signals}


def _signal_boost(item, needles, amount):
    text = item_text(item)
    return amount if any(n in text for n in needles) else 0.0


def score_components(item, rule):
    dupe_risk, _reasons, _neighbours = dupe_risk_estimate(item)
    return {
        "value_at_risk": value_score(item),
        "auth_boundary": boundary_score(item),
        "state_complexity": _clamp(
            _num(item.get("state_complexity", "medium"), 5)
            + _signal_boost(item, ("invariant", "accounting",
                                   "multi-step", "state machine"), 1)),
        "freshness": _clamp(
            freshness_score(item)
            + _signal_boost(item, ("recently changed", "new feature",
                                   "just shipped", "migration"), 2)),
        "payable_class": float(rule[3]),
        "chain_potential": _clamp(
            _num(item.get("chain_potential", "medium"), 5)
            + _signal_boost(item, ("incident", "exploit history",
                                   "postmortem", "bridge", "keeper"), 1)),
        "dupe_risk_inverse": _clamp(10 - dupe_risk),
        "effort_inverse": _clamp(10 - effort_score(item)),
    }


def total_score(components):
    return round(sum(components[k] * WEIGHTS[k] for k in WEIGHTS) * 10, 2)


def band(score):
    if score >= 75:
        return "critical-candidate"
    if score >= 60:
        return "high-candidate"
    if score >= 45:
        return "worth-a-look"
    return "park"


def build_hypotheses(surface):
    """surface: list of item dicts. Returns ranked hypothesis dicts."""
    hypotheses = []
    for index, item in enumerate(surface):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("title") or
                   item.get("target") or item.get("url") or
                   f"surface-{index + 1}")
        item_id = str(item.get("id") or f"S{index + 1}")
        structure = structure_analysis(item)
        for rule in match_rules(item):
            components = score_components(item, rule)
            score = round(max(0.0, min(100.0,
                                       total_score(components)
                                       + structure["delta"])), 2)
            dupe_risk, dupe_reasons, dupe_neighbours = dupe_risk_estimate(item)
            homes = (bug_map.map_surface(item)["mapped"][:3]
                     if bug_map else [])
            hypotheses.append({
                "id": f"{item_id}:{rule[0]}",
                "surface_id": item_id,
                "surface": name,
                "kind": str(item.get("kind", "")),
                "target": str(item.get("target") or item.get("url") or
                              item.get("address") or ""),
                "class": rule[0],
                "title": f"{rule[1]} on {name}",
                "score": score,
                "band": band(score),
                "components": {k: round(v, 2)
                               for k, v in components.items()},
                "dupe_risk": round(dupe_risk, 2),
                "dupe_reasons": dupe_reasons,
                "dupe_neighbours": dupe_neighbours,
                "dupe_action": ("run dupe-check before deep work"
                                if dupe_risk >= 7 else
                                "light dupe-check in hypothesis phase"),
                "structure": structure,
                "bug_homes": [{"id": h["id"], "era": h["era"],
                               "home": h["home"], "lane": h["lane"],
                               "signal_hits": h["signal_hits"]}
                              for h in homes],
                "pre_hunt_action": ("run pre-hunt dupe gate on "
                                    "these homes before hunter "
                                    "work (hunt.py precheck)"),
                "test_plan": list(rule[6]),
                "negative_control": rule[7],
                "kill_criteria": rule[8],
                "routing": {"skills": list(rule[4]), "tools": list(rule[5])},
            })
    # deterministic: score desc, then id asc so ties never shuffle
    hypotheses.sort(key=lambda h: (-h["score"], h["id"]))
    for rank, hyp in enumerate(hypotheses, 1):
        hyp["rank"] = rank
    return hypotheses


def load_surface(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        items = []
        for key in ("assets", "facts", "surface", "items", "endpoints",
                    "contracts"):
            value = data.get(key)
            if isinstance(value, list):
                items.extend(value)
        if items:
            return items
        return [data]
    raise ValueError("surface JSON must be a list or an object")


def render_md(hypotheses, source):
    lines = ["# Ranked hypotheses", "",
             f"Source surface: `{source}`. Scores are a triage order, "
             "not a severity claim. Severity defers to the program.", ""]
    if not hypotheses:
        lines.append("No rule matched the surface. Add signals, notes, "
                     "or explicit classes to the surface items.")
        return "\n".join(lines) + "\n"
    lines += ["| Rank | Score | Band | Class | Surface |",
              "|---|---|---|---|---|"]
    for h in hypotheses:
        lines.append(f"| {h['rank']} | {h['score']} | {h['band']} | "
                     f"{h['class']} | {h['surface']} |")
    for h in hypotheses:
        lines += ["", f"## {h['rank']}. {h['title']}", "",
                  f"Score {h['score']} ({h['band']}). "
                  f"Target: `{h['target'] or 'unspecified'}`.", "",
                  "Components: " + ", ".join(
                      f"{k}={v}" for k, v in h["components"].items()),
                  "", f"Dupe risk {h['dupe_risk']}/10 "
                  f"({'; '.join(h['dupe_reasons'])}): "
                  f"{h['dupe_action']}."]
        structure = h.get("structure") or {}
        if structure.get("reasons"):
            lines += ["", f"Structure {structure['delta']:+.0f}: "
                      + "; ".join(structure["reasons"]) + "."]
        lines += ["", "Test plan:"]
        lines += [f"- {step}" for step in h["test_plan"]]
        lines += ["", f"Negative control: {h['negative_control']}",
                  "", f"Kill criteria: {h['kill_criteria']}",
                  "", "Routing: skills " +
                  ", ".join(h["routing"]["skills"]) + "; tools " +
                  ", ".join(h["routing"]["tools"]) + "."]
    return "\n".join(lines) + "\n"


def cmd_rank(args):
    try:
        surface = load_surface(args.surface)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    hypotheses = build_hypotheses(surface)
    if getattr(args, "outcome_ledger", ""):
        if outcome_ledger is None:
            print("error: outcome_ledger module unavailable",
                  file=sys.stderr)
            return 2
        hypotheses = outcome_ledger.apply_to_hypotheses(
            hypotheses, outcome_ledger.load(args.outcome_ledger))
    if args.min_score is not None:
        hypotheses = [h for h in hypotheses if h["score"] >= args.min_score]
    if args.top:
        hypotheses = hypotheses[:args.top]
    for rank, hyp in enumerate(hypotheses, 1):
        hyp["rank"] = rank
    if args.format == "md":
        text = render_md(hypotheses, args.surface)
    else:
        text = json.dumps({"source": args.surface,
                           "count": len(hypotheses),
                           "hypotheses": hypotheses}, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"{len(hypotheses)} hypotheses -> {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_self_test():
    base = {"id": "S", "name": "vault withdraw",
            "signals": ["withdraw", "vault"], "auth": "user",
            "value_at_risk": 100000}
    unguarded_py = {**base, "language": "python", "code": (
        "def withdraw(amount):\n"
        "    send_external(amount)\n"
        "    vault.balance -= amount\n")}
    guarded_py = {**base, "language": "python", "code": (
        "def withdraw(amount):\n"
        "    require_owner(msg_sender)\n"
        "    vault.balance -= amount\n"
        "    send_external(amount)\n")}
    unguarded_js = {**base, "language": "javascript", "code": (
        "app.post('/withdraw', async (req, res) => {\n"
        "  await fetch(callbackUrl);\n"
        "  await db.account.update({ balance: 0 });\n"
        "});\n")}
    guarded_js = {**base, "language": "javascript", "code": (
        "app.post('/withdraw', requireLogin, async (req, res) => {\n"
        "  checkOwner(req.user);\n"
        "  await db.account.update({ balance: 0 });\n"
        "});\n")}
    plain = build_hypotheses([base])[0]
    cases = []
    for label, item, want_sign in (
            ("python unguarded write raises score", unguarded_py, 1),
            ("python guarded write lowers score", guarded_py, -1),
            ("javascript unguarded write raises score",
             unguarded_js, 1),
            ("javascript guarded write lowers score", guarded_js, -1)):
        hyp = build_hypotheses([item])[0]
        moved = (hyp["score"] > plain["score"]) if want_sign > 0 \
            else (hyp["score"] < plain["score"])
        cases.append((label, moved and bool(
            hyp["structure"]["reasons"])))
        print(f"  {label}: score {plain['score']} -> {hyp['score']}, "
              f"delta {hyp['structure']['delta']:+.0f}, reasons: "
              + "; ".join(hyp["structure"]["reasons"]))
    cases.append(("no code, no adjustment",
                  plain["structure"]["delta"] == 0.0))
    repeat = build_hypotheses([unguarded_py])[0]
    cases.append(("structural ranking is deterministic",
                  repeat["score"] == build_hypotheses(
                      [unguarded_py])[0]["score"]))
    failures = 0
    for label, ok in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Rank Critical/High hypotheses from surface facts. "
                    "Offline, deterministic, stdlib only.")
    sub = parser.add_subparsers(dest="command", required=True)
    rank = sub.add_parser("rank", help="rank hypotheses from a surface JSON")
    rank.add_argument("surface")
    rank.add_argument("--format", choices=("json", "md"), default="json")
    rank.add_argument("--json", action="store_true",
                      help="same as --format json (the default)")
    rank.add_argument("--top", type=int, default=0)
    rank.add_argument("--min-score", type=float, default=None)
    rank.add_argument("--out")
    rank.add_argument("--outcome-ledger", default="",
                      help="JSONL triage outcomes; per-class "
                           "weights adjust the ranking")
    rank.set_defaults(func=cmd_rank)
    self_test = sub.add_parser(
        "self-test", help="structural signals move scores, with reasons")
    self_test.set_defaults(func=lambda _args: cmd_self_test())
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
