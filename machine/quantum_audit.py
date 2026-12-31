#!/usr/bin/env python3
"""Quantum security audit machine: callable, not just readable.

The quantum lanes used to be two skills and a lab model. An agent
auditing a post-quantum target had to read the skill and invent
the steps. This module makes the path deterministic:

- surface detection: ML-DSA, ML-KEM, SLH-DSA, hybrid schemes,
  parameter sets, and pre-standard names (Dilithium, Kyber,
  SPHINCS+) in text or a source tree
- implementation checks: exact key/signature/ciphertext lengths
  per parameter set, canonical encoding shape, context-string
  binding, signed-message field coverage, parameter-set
  downgrade, and hybrid leg removal
- a mutation harness generalized from the Solana signature-vault
  lab: truncate, extend, flip, context-swap, field-swap,
  downgrade, and drop a hybrid leg against a toy verifier, safe
  and vulnerable shapes side by side

Stdlib only, no network, no real keys. The toy signatures are
keyed hashes standing in for the real schemes; what transfers is
the shape of the checks, not the cryptography. Sizes below are
the FIPS 203/204/205 encoded sizes, stated as facts.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# FIPS 204 (ML-DSA), FIPS 203 (ML-KEM), FIPS 205 (SLH-DSA) sizes.
PARAMETER_SETS = {
    "ML-DSA-44": {"family": "ML-DSA", "standard": "FIPS 204",
                  "level": 2, "public_key": 1312,
                  "secret_key": 2560, "signature": 2420},
    "ML-DSA-65": {"family": "ML-DSA", "standard": "FIPS 204",
                  "level": 3, "public_key": 1952,
                  "secret_key": 4032, "signature": 3309},
    "ML-DSA-87": {"family": "ML-DSA", "standard": "FIPS 204",
                  "level": 5, "public_key": 2592,
                  "secret_key": 4896, "signature": 4627},
    "ML-KEM-512": {"family": "ML-KEM", "standard": "FIPS 203",
                   "level": 1, "public_key": 800,
                   "secret_key": 1632, "ciphertext": 768,
                   "shared_secret": 32},
    "ML-KEM-768": {"family": "ML-KEM", "standard": "FIPS 203",
                   "level": 3, "public_key": 1184,
                   "secret_key": 2400, "ciphertext": 1088,
                   "shared_secret": 32},
    "ML-KEM-1024": {"family": "ML-KEM", "standard": "FIPS 203",
                    "level": 5, "public_key": 1568,
                    "secret_key": 3168, "ciphertext": 1568,
                    "shared_secret": 32},
    "SLH-DSA-SHA2-128s": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 1,
                          "public_key": 32, "secret_key": 64,
                          "signature": 7856},
    "SLH-DSA-SHA2-128f": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 1,
                          "public_key": 32, "secret_key": 64,
                          "signature": 17088},
    "SLH-DSA-SHA2-192s": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 3,
                          "public_key": 48, "secret_key": 96,
                          "signature": 16224},
    "SLH-DSA-SHA2-192f": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 3,
                          "public_key": 48, "secret_key": 96,
                          "signature": 35664},
    "SLH-DSA-SHA2-256s": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 5,
                          "public_key": 64, "secret_key": 128,
                          "signature": 29792},
    "SLH-DSA-SHA2-256f": {"family": "SLH-DSA",
                          "standard": "FIPS 205", "level": 5,
                          "public_key": 64, "secret_key": 128,
                          "signature": 49856},
}
# SHAKE variants share the SHA2 sizes in FIPS 205.
for _name in list(PARAMETER_SETS):
    if _name.startswith("SLH-DSA-SHA2-"):
        PARAMETER_SETS[_name.replace("SHA2", "SHAKE")] = dict(
            PARAMETER_SETS[_name])

LEGACY_NAMES = {
    "dilithium": ("ML-DSA", "pre-standard name; parameter sets "
                  "and encodings differ from FIPS 204"),
    "kyber": ("ML-KEM", "pre-standard name; FIPS 203 changed "
              "key generation and domain separation"),
    "sphincs": ("SLH-DSA", "pre-standard name; check whether "
                "the parameter set matches FIPS 205"),
    "falcon": ("FN-DSA", "draft standard; encodings still move"),
}

_CLASSICAL = ("x25519", "ed25519", "ecdsa", "p-256", "p256",
              "secp256k1", "rsa", "x448", "ed448")
_PQ_TERMS = ("ml-dsa", "ml-kem", "slh-dsa", "fn-dsa", "dilithium",
             "kyber", "sphincs", "falcon", "post-quantum",
             "post quantum", "quantum-safe", "quantum safe")
_LIBRARIES = ("liboqs", "pqclean", "noble-post-quantum",
              "solana-ml-dsa", "oqs-provider", "bouncycastle",
              "wolfssl", "mbedtls", "circl", "pqcrypto")


def _norm_param(name):
    text = re.sub(r"[\s_]+", "-", str(name).strip().upper())
    text = text.replace("MLDSA", "ML-DSA").replace(
        "MLKEM", "ML-KEM").replace("SLHDSA", "SLH-DSA")
    return text


def detect_surface(text):
    """Find the post-quantum surface in a blob of text or code."""
    raw = str(text or "")
    low = raw.lower()
    params = []
    for name in PARAMETER_SETS:
        if name.lower() in low:
            params.append(name)
    families = sorted({PARAMETER_SETS[p]["family"] for p in params})
    for term, family in (("ml-dsa", "ML-DSA"), ("ml-kem", "ML-KEM"),
                         ("slh-dsa", "SLH-DSA"), ("fn-dsa", "FN-DSA")):
        if term in low and family not in families:
            families.append(family)
    legacy = [{"name": name, "maps_to": fam, "note": note}
              for name, (fam, note) in LEGACY_NAMES.items()
              if name in low]
    classical = sorted({c for c in _CLASSICAL if c in low})
    pq_present = bool(families or legacy
                      or any(t in low for t in _PQ_TERMS))
    hybrid = bool(pq_present and classical)
    signals = []
    if re.search(r"fallback|downgrade|negotiat", low):
        signals.append("negotiation-or-fallback language present; "
                       "check parameter-set downgrade")
    if re.search(r"context\s*[:=]|ctx\b|domain.?separat", low):
        signals.append("context/domain-separation mentioned; "
                       "verify it is bound, not decorative")
    if re.search(r"hybrid", low) and not classical:
        signals.append("claims hybrid but no classical leg named; "
                       "one leg may already be removable")
    if legacy:
        signals.append("pre-standard algorithm names present; "
                       "encodings may not match the FIPS form")
    return {
        "quantum_surface": pq_present,
        "families": sorted(families),
        "parameter_sets": sorted(params),
        "legacy_names": legacy,
        "classical_legs": classical,
        "hybrid": hybrid,
        "libraries": sorted({lib for lib in _LIBRARIES
                             if lib in low}),
        "risk_signals": signals,
        "routed_skills": routed_skills(low) if pq_present else [],
    }


def routed_skills(surface_text):
    """Skills the router lifts when a quantum surface appears."""
    low = str(surface_text).lower()
    skills = ["quantum-security-hunting",
              "consensus-crypto-implementation"]
    if "solana" in low or "pinocchio" in low or "vault" in low:
        skills.append("solana-signature-vault-audit")
    if "formal" in low or "lean" in low or "proof" in low:
        skills.append("formal-spec-adequacy")
    return skills


def detect_tree(root, max_files=400, max_bytes=262144):
    """Scan a source tree for the quantum surface, bounded."""
    base = Path(root)
    if not base.exists():
        return {"ok": False, "reason": f"no such path: {root}"}
    files = [base] if base.is_file() else sorted(
        p for p in base.rglob("*") if p.is_file())
    scanned, hits = 0, []
    combined = []
    for path in files[:max_files]:
        try:
            if path.stat().st_size > max_bytes:
                continue
            text = path.read_text(encoding="utf-8",
                                  errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        surface = detect_surface(text)
        if surface["quantum_surface"]:
            hits.append({"path": str(path),
                         "families": surface["families"],
                         "parameter_sets":
                             surface["parameter_sets"]})
            combined.append(text)
    surface = detect_surface("\n".join(combined))
    surface.update({"ok": True, "files_scanned": scanned,
                    "files_with_surface": hits})
    return surface


def _decode(value):
    """Hex or base64 artifact bytes; None when undecodable."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    text = str(value).strip()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return bytes.fromhex(text)
    except ValueError:
        pass
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _finding(check, ok, detail, severity="high"):
    return {"check": check, "ok": bool(ok), "detail": detail,
            "severity": "none" if ok else severity}


def check_artifact(spec):
    """Implementation checks on one described artifact.

    spec keys: parameter_set, public_key_len / secret_key_len /
    signature_len / ciphertext_len (or *_hex / *_b64 carrying the
    bytes), context, expected_context, signed_fields,
    required_fields, trailing_bytes_allowed.
    """
    spec = dict(spec or {})
    param = _norm_param(spec.get("parameter_set", ""))
    findings, run, not_run = [], [], []
    meta = PARAMETER_SETS.get(param)
    if meta is None:
        findings.append(_finding(
            "parameter-set-known", False,
            f"unknown parameter set {spec.get('parameter_set')!r}; "
            "cannot verify sizes against a standard"))
        return {"ok": False, "parameter_set": param,
                "findings": findings, "checks_run": run,
                "checks_not_run": ["sizes", "canonical",
                                   "context", "message-binding"],
                "denominator": 5}
    run.append("parameter-set-known")
    for field in ("public_key", "secret_key", "signature",
                  "ciphertext", "shared_secret"):
        if field not in meta:
            continue
        raw = spec.get(f"{field}_hex", spec.get(f"{field}_b64"))
        length = spec.get(f"{field}_len")
        data = _decode(raw) if raw is not None else None
        if data is not None:
            length = len(data)
        if length is None:
            not_run.append(f"{field}-length")
            continue
        run.append(f"{field}-length")
        findings.append(_finding(
            f"{field}-length", length == meta[field],
            f"{field} is {length} bytes, {param} requires "
            f"exactly {meta[field]}"))
        if data is not None:
            run.append(f"{field}-canonical")
            findings.append(_finding(
                f"{field}-canonical",
                len(data) == meta[field]
                and any(data)
                and not spec.get("trailing_bytes_allowed"),
                "exact length, non-zero, no trailing bytes "
                "tolerated" if len(data) == meta[field]
                else "non-canonical encoding shape: wrong "
                     "length or trailing garbage accepted",
                severity="medium"))
    if "context" in spec or "expected_context" in spec:
        run.append("context-binding")
        findings.append(_finding(
            "context-binding",
            spec.get("context") == spec.get("expected_context")
            and bool(spec.get("expected_context")),
            "context string matches the expected domain"
            if spec.get("context") == spec.get("expected_context")
            else "context missing or different from the expected "
                 "domain; cross-protocol replay shape"))
    else:
        not_run.append("context-binding")
    signed = set(spec.get("signed_fields") or [])
    required = set(spec.get("required_fields") or [])
    if required:
        run.append("message-binding")
        missing = sorted(required - signed)
        findings.append(_finding(
            "message-binding", not missing,
            "every required field is inside the signed message"
            if not missing else
            f"fields outside the signed message: {missing}; "
            "each one is swappable after signing"))
    else:
        not_run.append("message-binding")
    ok = all(f["ok"] for f in findings)
    return {"ok": ok, "parameter_set": param, "meta": meta,
            "findings": findings, "checks_run": run,
            "checks_not_run": not_run,
            "denominator": len(run) + len(not_run)}


def check_config(config):
    """Negotiation checks: downgrade and hybrid leg removal."""
    config = dict(config or {})
    findings, run, not_run = [], [], []
    allowed = [_norm_param(p)
               for p in config.get("allowed_parameter_sets") or []]
    minimum = _norm_param(config.get("minimum_parameter_set", ""))
    negotiated = _norm_param(
        config.get("negotiated_parameter_set", ""))
    if minimum in PARAMETER_SETS and negotiated in PARAMETER_SETS:
        run.append("downgrade")
        same_family = (PARAMETER_SETS[minimum]["family"]
                       == PARAMETER_SETS[negotiated]["family"])
        ok = same_family and (
            PARAMETER_SETS[negotiated]["level"]
            >= PARAMETER_SETS[minimum]["level"])
        findings.append(_finding(
            "downgrade", ok,
            f"negotiated {negotiated} meets floor {minimum}"
            if ok else
            f"negotiated {negotiated} is below floor {minimum} "
            "or a different family; downgrade shape"))
    else:
        not_run.append("downgrade")
    if allowed:
        run.append("allowed-set")
        unknown = [p for p in allowed if p not in PARAMETER_SETS]
        findings.append(_finding(
            "allowed-set", not unknown,
            "every allowed parameter set is a standard set"
            if not unknown else
            f"non-standard sets allowed: {unknown}",
            severity="medium"))
    else:
        not_run.append("allowed-set")
    required_legs = [str(x).lower() for x in
                     config.get("hybrid_required_legs") or []]
    present_legs = [str(x).lower() for x in
                    config.get("hybrid_present_legs") or []]
    if required_legs:
        run.append("hybrid-legs")
        missing = [leg for leg in required_legs
                   if leg not in present_legs]
        findings.append(_finding(
            "hybrid-legs", not missing,
            "every required hybrid leg is present and required"
            if not missing else
            f"hybrid legs removable or absent: {missing}; "
            "the scheme degrades to the remaining leg"))
    else:
        not_run.append("hybrid-legs")
    if "classical_fallback_allowed" in config:
        run.append("classical-fallback")
        findings.append(_finding(
            "classical-fallback",
            not config["classical_fallback_allowed"],
            "no classical-only fallback"
            if not config["classical_fallback_allowed"] else
            "classical-only fallback allowed; the quantum leg "
            "is optional in practice"))
    else:
        not_run.append("classical-fallback")
    return {"ok": all(f["ok"] for f in findings),
            "findings": findings, "checks_run": run,
            "checks_not_run": not_run,
            "denominator": len(run) + len(not_run)}


# --- Mutation harness, generalized from the signature-vault lab ---

def _toy_sign(key, message, context, length):
    body = hmac.new(key, message, hashlib.sha256).digest()
    tag = hmac.new(key, b"ctx:" + context,
                   hashlib.sha256).digest()
    seed = body + tag
    return (seed + bytes(length))[:length]


def _toy_verify(key, message, signature, context, length,
                strict=True, required_legs=("pq",),
                present_legs=("pq",)):
    if strict:
        if len(signature) != length:
            return False
        if set(required_legs) - set(present_legs):
            return False
        return hmac.compare_digest(
            signature, _toy_sign(key, message, context, length))
    # Vulnerable shape: prefix compare only, legs not enforced.
    return hmac.compare_digest(signature[:32],
                               _toy_sign(key, message, context,
                                         length)[:32])


def mutation_sweep(parameter_set="ML-DSA-44", context=b"vault",
                   fields=None):
    """Mutate a seed artifact; safe shape rejects, lax accepts.

    Returns per-mutation verdicts for both shapes plus the honest
    seed as negative control. Fields default to a vault order.
    """
    param = _norm_param(parameter_set)
    meta = PARAMETER_SETS.get(param)
    if meta is None or "signature" not in meta:
        return {"ok": False,
                "reason": f"{param} has no signature to mutate"}
    length = meta["signature"]
    fields = dict(fields or {"amount": 500, "destination": "dest",
                             "nonce": 1})
    key = b"toy-pq-key"

    def message(f):
        return json.dumps(f, sort_keys=True).encode()

    seed = _toy_sign(key, message(fields), context, length)
    mutations = {}

    def verdict(sig, f=None, ctx=context, legs=("pq", "classical")):
        f = fields if f is None else f
        return {
            "safe_accepts": _toy_verify(
                key, message(f), sig, ctx, length, strict=True,
                required_legs=("pq", "classical"),
                present_legs=legs),
            "vulnerable_accepts": _toy_verify(
                key, message(f), sig, ctx, length, strict=False,
                required_legs=("pq", "classical"),
                present_legs=legs),
        }

    mutations["honest-seed"] = verdict(seed)
    mutations["truncated"] = verdict(seed[:64])
    mutations["extended"] = verdict(seed + b"\x00" * 32)
    for pos in (0, 31, 32, length // 2, length - 1):
        mutated = bytearray(seed)
        mutated[pos] ^= 0xFF
        mutations[f"flip-{pos}"] = verdict(bytes(mutated))
    mutations["context-swap"] = verdict(seed, ctx=b"other-protocol")
    swapped = dict(fields)
    first = sorted(fields)[0]
    swapped[first] = "swapped" if isinstance(
        fields[first], str) else fields[first] + 1
    mutations["field-swap"] = verdict(seed, f=swapped)
    mutations["hybrid-leg-dropped"] = verdict(
        seed, legs=("classical",))
    # Downgrade: a signature at a weaker set's length presented
    # where this set is required.
    weaker = [p for p, m in PARAMETER_SETS.items()
              if m["family"] == meta["family"]
              and m["level"] < meta["level"]]
    if weaker:
        weak_len = PARAMETER_SETS[sorted(weaker)[0]]["signature"]
        weak_sig = _toy_sign(key, message(fields), context,
                             weak_len)
        mutations["parameter-downgrade"] = verdict(weak_sig)
    attacks = {k: v for k, v in mutations.items()
               if k != "honest-seed"}
    return {
        "ok": True, "parameter_set": param,
        "mutations": mutations,
        "safe_rejected": sum(1 for v in attacks.values()
                             if not v["safe_accepts"]),
        "attack_count": len(attacks),
        "vulnerable_accepted": sorted(
            k for k, v in attacks.items()
            if v["vulnerable_accepts"]),
        "honest_accepted": mutations["honest-seed"]["safe_accepts"],
    }


# --- Deep-dive delta: vectors, timing, probes, CBOM, formal ---

WYCHEPROOF_ATTRIBUTION = (
    "Vector format follows Wycheproof (Google, Apache-2.0); "
    "no vector data is vendored in this repo, supply your own "
    "checkout. PQClean is archived upstream and is not used.")
WYCHEPROOF_SUPPORTED = ("ML-KEM", "ML-DSA")


def wycheproof_gate(document, verifier=None):
    """Gate a Wycheproof-style PQC vector file.

    Parses algorithm/testGroups/tests, counts valid, invalid,
    and acceptable cases, and labels coverage honestly: ML-KEM
    and ML-DSA vector sets exist upstream, SLH-DSA coverage is
    a known gap and is labelled NOT RUN, never passed silently.
    With a verifier callable(test) -> bool, every case runs and
    valid must accept, invalid must reject, acceptable may do
    either. Without one this is a schema gate only and says so.
    """
    doc = dict(document or {})
    algorithm = str(doc.get("algorithm", ""))
    family = next((f for f in ("ML-KEM", "ML-DSA", "SLH-DSA",
                               "FN-DSA")
                   if f in algorithm.upper()), "")
    tests = []
    for group in doc.get("testGroups") or []:
        for test in group.get("tests") or []:
            tests.append(test)
    counts = {"valid": 0, "invalid": 0, "acceptable": 0,
              "other": 0}
    for test in tests:
        result = str(test.get("result", "")).lower()
        counts[result if result in counts else "other"] += 1
    gap = family == "SLH-DSA"
    base = {"algorithm": algorithm, "family": family,
            "tests": len(tests), "counts": counts,
            "attribution": WYCHEPROOF_ATTRIBUTION,
            "coverage": ("gap: no upstream SLH-DSA vector set; "
                         "labelled NOT RUN" if gap else
                         "supported" if family in
                         WYCHEPROOF_SUPPORTED else
                         "unknown family")}
    if not tests:
        return {**base, "verdict": "fail",
                "reason": "no tests parsed; empty vector file "
                          "is not a pass"}
    if verifier is None:
        return {**base, "verdict": "warn",
                "execution": "NOT RUN: schema gate only, pass a "
                             "verifier to execute cases"}
    failures = []
    for test in tests:
        expected = str(test.get("result", "")).lower()
        try:
            accepted = bool(verifier(test))
        except Exception as exc:  # a crash on a vector is data
            failures.append({"tcId": test.get("tcId"),
                             "error": str(exc)})
            continue
        if expected == "valid" and not accepted:
            failures.append({"tcId": test.get("tcId"),
                             "error": "valid case rejected"})
        elif expected == "invalid" and accepted:
            failures.append({"tcId": test.get("tcId"),
                             "error": "invalid case accepted"})
    return {**base, "execution": "ran",
            "verdict": "fail" if failures else "pass",
            "failures": failures,
            "denominator": len(tests)}


CONSTANT_TIME_TAXONOMY = {
    "kyberslash": "secret-dependent division timing in ML-KEM "
                  "decapsulation (KyberSlash shape): division "
                  "or modulo on secret-derived values",
    "gofetch": "data-memory-dependent prefetcher leakage "
               "(GoFetch shape): secret-dependent memory "
               "addresses train the prefetcher",
    "secret-branch": "branch direction depends on secret bits",
    "secret-index": "table or array index depends on secret "
                    "values (cache timing)",
    "early-exit": "comparison or rejection exits early on "
                  "secret mismatch",
    "variable-length": "loop count or encoding length depends "
                       "on secret values",
}


def tvla(samples_a, samples_b, threshold=4.5):
    """Welch t-test leakage assessment (TVLA shape).

    Two timing sample sets, fixed-vs-random or class A vs B.
    |t| above the threshold (4.5 is the usual gate) is treated
    as leakage evidence, not proof of exploitability; below it
    is no evidence at this sample size, not proof of safety.
    """
    import math
    import statistics
    a = [float(x) for x in samples_a or []]
    b = [float(x) for x in samples_b or []]
    if len(a) < 10 or len(b) < 10:
        return {"verdict": "inconclusive",
                "reason": "fewer than 10 samples per class; "
                          "collect more before claiming either "
                          "way", "n_a": len(a), "n_b": len(b),
                "threshold": threshold,
                "taxonomy": CONSTANT_TIME_TAXONOMY}
    mean_a, mean_b = statistics.fmean(a), statistics.fmean(b)
    var_a = statistics.variance(a)
    var_b = statistics.variance(b)
    denom = math.sqrt(var_a / len(a) + var_b / len(b))
    t_stat = 0.0 if denom == 0 else (mean_a - mean_b) / denom
    leak = abs(t_stat) > threshold
    return {"verdict": "leak" if leak else "no-evidence",
            "t_statistic": round(t_stat, 4),
            "threshold": threshold,
            "mean_a": mean_a, "mean_b": mean_b,
            "n_a": len(a), "n_b": len(b),
            "note": "|t| > threshold is leakage evidence to "
                    "investigate, not an exploit; below it is "
                    "absence of evidence at this sample size",
            "taxonomy": CONSTANT_TIME_TAXONOMY}


def hybrid_downgrade_probes(config=None):
    """Probe plan for hybrid negotiation, expected-reject each."""
    config = dict(config or {})
    legs = [str(x) for x in
            config.get("hybrid_required_legs")
            or ["classical", "pq"]]
    probes = []
    for leg in legs:
        probes.append({
            "probe": f"strip-{leg}-leg",
            "action": f"present the handshake with the {leg} "
                      "leg removed or zeroed",
            "expected": "reject",
            "severity": "critical",
            "why": "a removable leg means the scheme silently "
                   "degrades to the remaining leg"})
    probes.extend([
        {"probe": "parameter-downgrade",
         "action": "offer only the weakest allowed parameter "
                   "set, then below the floor",
         "expected": "reject below floor",
         "severity": "high",
         "why": "negotiation must not be attacker-steerable "
                "under the configured minimum"},
        {"probe": "classical-only-fallback",
         "action": "claim no PQ support and request the "
                   "classical-only path",
         "expected": "reject or explicit recorded decision",
         "severity": "high",
         "why": "optional PQ is decorative PQ"},
        {"probe": "context-removal",
         "action": "replay a signature or ciphertext under an "
                   "empty or foreign context string",
         "expected": "reject", "severity": "high",
         "why": "unbound context is cross-protocol replay"},
        {"probe": "leg-substitution",
         "action": "swap one leg's key or ciphertext for an "
                   "attacker-chosen value, keep the other",
         "expected": "reject", "severity": "critical",
         "why": "legs must be bound to each other and to the "
                "transcript, not verified in isolation"},
        {"probe": "transcript-truncation",
         "action": "truncate the negotiated transcript the "
                   "signatures cover",
         "expected": "reject", "severity": "high",
         "why": "uncovered transcript fields are swappable"},
    ])
    return {"probes": probes, "count": len(probes),
            "rule": "every probe expects rejection; an accept "
                    "is a finding, a timeout is inconclusive, "
                    "never a pass"}


def cbom_readiness(inventory):
    """CBOM-style inventory scoring for quantum readiness.

    Each asset: name, algorithm, parameter_set, usage, hybrid.
    Scores readiness, queues classical and legacy assets for
    migration first, and names the denominator.
    """
    assets = list(inventory or [])
    scored, queue = [], []
    points = {"pq": 100, "hybrid": 80, "legacy-pq": 40,
              "classical": 0, "unknown": 20}
    for asset in assets:
        algo = str(asset.get("algorithm", ""))
        surface = detect_surface(algo)
        if surface["legacy_names"]:
            kind = "legacy-pq"
        elif surface["quantum_surface"] and asset.get("hybrid"):
            kind = "hybrid"
        elif surface["quantum_surface"]:
            kind = "pq"
        elif any(c in algo.lower() for c in _CLASSICAL):
            kind = "classical"
        else:
            kind = "unknown"
        entry = {"name": asset.get("name", ""),
                 "algorithm": algo, "kind": kind,
                 "score": points[kind],
                 "usage": asset.get("usage", "")}
        scored.append(entry)
        if kind in ("classical", "legacy-pq", "unknown"):
            queue.append(entry)
    total = (sum(e["score"] for e in scored) / len(scored)
             if scored else 0)
    band = ("ready" if total >= 80 else
            "migrating" if total >= 40 else "exposed")
    queue.sort(key=lambda e: e["score"])
    return {"score": round(total, 1), "band": band,
            "assets": scored, "migration_queue": queue,
            "denominator": len(scored),
            "note": "classical public-key assets are "
                    "harvest-now-decrypt-later exposed; legacy "
                    "PQ names need encoding re-verification "
                    "against the FIPS form"}


FORMAL_CHECKLIST = (
    ("spec-correspondence",
     "implementation proven or tested against the FIPS spec "
     "model, parameter generation included (mlkem-native and "
     "mldsa-native shape)"),
    ("constant-time",
     "constant-time claims backed by proof or TVLA evidence, "
     "division and prefetcher shapes named"),
    ("memory-safety",
     "memory safety verified or fuzzed at the parsing "
     "boundary, oversized inputs rejected before allocation"),
    ("randomness",
     "key generation randomness source and failure behaviour "
     "specified; hedged signing where the standard allows"),
    ("encoding-canonicality",
     "non-canonical encodings rejected, exact lengths "
     "enforced, trailing bytes refused"),
    ("context-binding",
     "context string and transcript binding proven across "
     "every signed or encapsulated field"),
    ("build-reproducibility",
     "build is reproducible and the deployed artifact matches "
     "the verified source"),
    ("side-channel-scope",
     "what the proof does not cover is written down: fault "
     "injection, power, EM, microarchitecture"),
)


def formal_checklist(evidence=None):
    """Formal-verification audit checklist with evidence state."""
    evidence = dict(evidence or {})
    items = []
    for key, description in FORMAL_CHECKLIST:
        state = str(evidence.get(key, "unknown")).lower()
        items.append({
            "item": key, "description": description,
            "state": state if state in
            ("proven", "tested", "claimed", "unknown")
            else "unknown"})
    proven = sum(1 for i in items if i["state"] == "proven")
    return {"items": items, "proven": proven,
            "denominator": len(items),
            "rule": "claimed is not proven; unknown is NOT RUN, "
                    "never a pass"}


FAULT_TAXONOMY = {
    "bit-flip": "single or multi-bit flips in signature, "
                "ciphertext, or key material",
    "truncation-extension": "shortened or padded encodings "
                            "accepted by a lax parser",
    "context-swap": "valid artifact replayed under a foreign "
                    "context or protocol",
    "field-swap": "unsigned fields changed after signing",
    "downgrade": "weaker parameter set negotiated or accepted",
    "leg-removal": "one hybrid leg stripped or zeroed",
    "timing": "secret-dependent timing, division, cache, or "
              "prefetcher leakage",
    "fault-injection": "voltage, clock, or EM glitch skipping "
                       "a verification branch",
    "rng-failure": "weak, repeated, or attacker-influenced "
                   "randomness in keygen or signing",
    "replay": "consumed nonce, order, or ciphertext reused",
}


def fault_plan():
    return {"taxonomy": FAULT_TAXONOMY,
            "count": len(FAULT_TAXONOMY),
            "rule": "each class gets a case or an explicit "
                    "NOT RUN label with a reason"}


CLASSICAL_VULN = {
    "rsa": "Shor breaks RSA key transport and signatures",
    "ecdsa": "Shor breaks ECDSA signatures",
    "ecdh": "Shor breaks ECDH key agreement",
    "x25519": "classical leg only, needs hybrid PQ leg",
    "ed25519": "Shor breaks Ed25519 signatures",
    "dsa": "Shor breaks DSA",
    "diffie-hellman": "Shor breaks finite-field DH",
    "secp256k1": "Shor breaks secp256k1 keys",
    "p-256": "Shor breaks P-256 keys",
    "sha1": "weak hash, collision-broken classically",
    "md5": "weak hash, collision-broken classically",
    "des": "weak cipher, brute-forceable classically",
    "3des": "weak cipher, deprecated",
    "rc4": "weak cipher, biased keystream",
}


def classical_exposure(text):
    """Inventory quantum-vulnerable classical crypto in text."""
    low = (text or "").lower()
    # PQC algorithm names contain classical substrings (ML-DSA has "dsa",
    # SLH-DSA too). Strip PQC tokens first so they never count as classical.
    pqc_names = re.sub(
        r"\b(?:ml[-_ ]?dsa(?:[-_ ]?\d+)?|ml[-_ ]?kem(?:[-_ ]?\d+)?|"
        r"slh[-_ ]?dsa|fips[-_ ]?20[345]|kyber\d*|dilithium\d*|"
        r"sphincs?\+?|falcon\d*|lms|xmss)\b", " ", low)
    hits = [{"algorithm": k, "risk": v}
            for k, v in CLASSICAL_VULN.items() if k in pqc_names]
    pq = detect_surface(text)["quantum_surface"]
    return {"exposed": hits, "count": len(hits),
            "pq_present": pq,
            "verdict": ("fail" if hits and not pq else
                        "warn" if hits else "pass")}


def hndl_score(data_lifetime_years, migration_years,
               quantum_threat_years):
    """Mosca inequality: X + Y > Z means already too late."""
    x, y, z = (float(data_lifetime_years), float(migration_years),
               float(quantum_threat_years))
    margin = z - (x + y)
    band = ("critical" if margin < 0 else
            "urgent" if margin < 3 else
            "plan" if margin < 7 else "monitor")
    return {"x_lifetime": x, "y_migration": y, "z_threat": z,
            "margin_years": margin, "band": band,
            "harvest_now_decrypt_later": margin < 0}


def acvp_gate(document, runner=None):
    """ACVP/KAT vector gate, same honesty shape as Wycheproof."""
    groups = (document or {}).get("testGroups") or []
    tests = [t for g in groups for t in g.get("tests", [])]
    if not tests:
        return {"verdict": "warn", "coverage": "NOT RUN: no vectors",
                "total": 0}
    if runner is None:
        return {"verdict": "warn", "total": len(tests),
                "coverage": "NOT RUN: schema only, no runner"}
    bad = [t.get("tcId") for t in tests
           if bool(runner(t)) != (t.get("result") == "valid")]
    return {"verdict": "fail" if bad else "pass",
            "total": len(tests), "mismatches": bad,
            "coverage": "executed"}


CT_PATTERNS = [
    ("secret-branch", r"if\s*\([^)]*\b(secret|sk|key|seed)\b"),
    ("secret-division", r"\b(secret|sk|coeff)\w*\s*/\s*\w"),
    ("secret-index", r"\[\s*(secret|sk|key)\w*\s*\]"),
    ("early-exit-compare", r"memcmp|strcmp|==\s*expected"),
    ("variable-time-mod", r"%\s*(3329|8380417)"),
]


def ct_source_lint(text):
    """Heuristic constant-time lint over source text.

    Flags secret-dependent branch/division/index shapes
    (KyberSlash class). Heuristic only: a clean lint is not
    proof, TVLA measurement decides.
    """
    import re
    hits = []
    for name, pat in CT_PATTERNS:
        for m in re.finditer(pat, text or ""):
            hits.append({"pattern": name,
                         "excerpt": m.group(0)[:60]})
    return {"hits": hits, "count": len(hits),
            "verdict": "warn" if hits else "pass",
            "note": "heuristic; confirm with TVLA"}


def rng_check(config):
    """Entropy source check for PQ key generation."""
    config = dict(config or {})
    findings = []
    src = str(config.get("entropy_source", "")).lower()
    findings.append(_finding(
        "csprng-source",
        any(k in src for k in ("getrandom", "arc4random",
                               "os.urandom", "secrets",
                               "getentropy", "drbg")),
        f"entropy_source={src or 'unstated'}"))
    findings.append(_finding(
        "no-seeded-prng",
        not config.get("seeded_prng_for_keys"),
        "seeded PRNG must not generate PQ keys"))
    findings.append(_finding(
        "hedged-signing",
        bool(config.get("hedged_signing", True)),
        "ML-DSA hedged signing preferred over deterministic",
        severity="medium"))
    failed = [f for f in findings if not f["ok"]]
    return {"findings": findings,
            "verdict": "fail" if failed else "pass",
            "denominator": len(findings)}


def tls_ssh_probe_plan(host="target"):
    """Live-surface probe plan, plan only, no traffic sent."""
    return {"host": host, "count": 6, "probes": [
        "TLS hybrid-first ClientHello (X25519MLKEM768) accepted?",
        "TLS classical-only offered: server still picks classical?",
        "TLS explicit curve list silently drops hybrid default?",
        "cert chain signature algorithm quantum-vulnerable?",
        "SSH kex offers sntrup761x25519 or mlkem768 hybrid?",
        "SSH host key algorithm classical-only with no PQ plan?",
    ], "note": "plan only; run inside signed scope"}



def audit(spec):
    """One call: detect, check artifact, check config, mutate."""
    spec = dict(spec or {})
    surface = detect_surface(spec.get("surface_text", ""))
    if spec.get("artifact"):
        artifact = check_artifact(spec["artifact"])
    else:
        artifact = {"ok": False, "findings": [],
                    "checks_run": [],
                    "checks_not_run": ["parameter-set-known",
                                       "sizes", "canonical",
                                       "context",
                                       "message-binding"],
                    "denominator": 5}
    config = check_config(spec.get("config") or {})
    sweep = mutation_sweep(
        (spec.get("artifact") or {}).get(
            "parameter_set", "ML-DSA-44"))
    findings = artifact["findings"] + config["findings"]
    failed = [f for f in findings if not f["ok"]]
    not_run = artifact["checks_not_run"] + config["checks_not_run"]
    extras = {}
    if spec.get("wycheproof"):
        extras["wycheproof"] = wycheproof_gate(spec["wycheproof"])
        if extras["wycheproof"]["verdict"] == "fail":
            failed.append({"check": "wycheproof"})
        elif extras["wycheproof"]["verdict"] == "warn":
            not_run.append("wycheproof-execution")
    if spec.get("tvla"):
        samples = spec["tvla"]
        extras["tvla"] = tvla(samples.get("a"), samples.get("b"),
                              samples.get("threshold", 4.5))
        if extras["tvla"]["verdict"] == "leak":
            failed.append({"check": "tvla-leak"})
        elif extras["tvla"]["verdict"] == "inconclusive":
            not_run.append("tvla")
    if spec.get("cbom"):
        extras["cbom"] = cbom_readiness(spec["cbom"])
    if spec.get("formal_evidence") is not None:
        extras["formal"] = formal_checklist(
            spec["formal_evidence"])
    extras["classical_exposure"] = classical_exposure(
        spec.get("surface_text", ""))
    if spec.get("hndl"):
        h = spec["hndl"]
        extras["hndl"] = hndl_score(h.get("lifetime", 0),
                                    h.get("migration", 0),
                                    h.get("threat", 0))
    if spec.get("source_text"):
        extras["ct_lint"] = ct_source_lint(spec["source_text"])
    if spec.get("rng"):
        extras["rng"] = rng_check(spec["rng"])
        if extras["rng"]["verdict"] == "fail":
            failed.append({"check": "rng"})
    extras["downgrade_probes"] = hybrid_downgrade_probes(
        spec.get("config") or {})
    verdict = ("fail" if failed else
               "warn" if not_run or surface["risk_signals"]
               else "pass")
    return {"verdict": verdict, "surface": surface,
            "artifact": artifact, "config": config,
            "mutation_sweep": sweep, **extras,
            "failed_checks": [f["check"] for f in failed],
            "checks_not_run": not_run,
            "denominator": artifact["denominator"]
            + config["denominator"]}


def example():
    return {
        "surface_text": "hybrid X25519 + ML-KEM-768, ML-DSA-44 "
                        "signatures via liboqs, context bound",
        "artifact": {
            "parameter_set": "ML-DSA-44",
            "signature_len": 2420, "public_key_len": 1312,
            "secret_key_len": 2560,
            "context": "vault", "expected_context": "vault",
            "signed_fields": ["amount", "destination", "nonce"],
            "required_fields": ["amount", "destination", "nonce"],
        },
        "config": {
            "allowed_parameter_sets": ["ML-DSA-44", "ML-KEM-768"],
            "minimum_parameter_set": "ML-DSA-44",
            "negotiated_parameter_set": "ML-DSA-44",
            "hybrid_required_legs": ["x25519", "ml-kem-768"],
            "hybrid_present_legs": ["x25519", "ml-kem-768"],
            "classical_fallback_allowed": False,
        },
    }


def self_test():
    surface = detect_surface(
        "X25519MLKEM768 hybrid, dilithium signatures, liboqs")
    assert surface["quantum_surface"] and surface["hybrid"]
    assert surface["legacy_names"]
    good = audit(example())
    assert good["verdict"] == "pass", good
    bad = audit({"artifact": {"parameter_set": "ML-DSA-44",
                              "signature_len": 64},
                 "config": {"classical_fallback_allowed": True}})
    assert bad["verdict"] == "fail"
    sweep = mutation_sweep()
    assert sweep["safe_rejected"] == sweep["attack_count"]
    assert sweep["honest_accepted"]
    assert "truncated" in sweep["vulnerable_accepted"]
    gate = wycheproof_gate(
        {"algorithm": "ML-KEM-768", "testGroups": [{"tests": [
            {"tcId": 1, "result": "valid"},
            {"tcId": 2, "result": "invalid"}]}]},
        verifier=lambda t: t["result"] == "valid")
    assert gate["verdict"] == "pass"
    gap = wycheproof_gate(
        {"algorithm": "SLH-DSA", "testGroups": [{"tests": [
            {"tcId": 1, "result": "valid"}]}]})
    assert "NOT RUN" in gap["coverage"]
    leak = tvla([100.0 + i % 3 for i in range(50)],
                [200.0 + i % 3 for i in range(50)])
    assert leak["verdict"] == "leak"
    cbom = cbom_readiness([
        {"name": "tls", "algorithm": "X25519"},
        {"name": "sign", "algorithm": "ML-DSA-44"}])
    assert cbom["migration_queue"][0]["name"] == "tls"
    assert hybrid_downgrade_probes()["count"] >= 6
    assert formal_checklist()["denominator"] == 8
    assert fault_plan()["count"] == 10
    assert classical_exposure("RSA ECDSA")["verdict"] == "fail"
    assert hndl_score(10, 5, 12)["band"] == "critical"
    assert acvp_gate({})["verdict"] == "warn"
    assert ct_source_lint("if (secret) x();")["count"] >= 1
    assert rng_check({"entropy_source": "getrandom"})[
        "verdict"] == "pass"
    assert tls_ssh_probe_plan()["count"] == 6
    return {"ok": True, "parameter_sets": len(PARAMETER_SETS)}


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    detect = sub.add_parser("detect")
    detect.add_argument("--text", default="")
    detect.add_argument("--path", default="")
    check = sub.add_parser("check")
    check.add_argument("spec", help="JSON spec file, or - for stdin")
    mutate = sub.add_parser("mutate")
    mutate.add_argument("--parameter-set", default="ML-DSA-44")
    vectors = sub.add_parser("wycheproof")
    vectors.add_argument("file")
    timing = sub.add_parser("tvla")
    timing.add_argument("file", help="JSON {a: [...], b: [...]}")
    sub.add_parser("probes")
    cbom = sub.add_parser("cbom")
    cbom.add_argument("file", help="JSON inventory list")
    sub.add_parser("formal")
    sub.add_parser("faults")
    sub.add_parser("probes-tls")
    hndl = sub.add_parser("hndl")
    hndl.add_argument("--lifetime", type=float, default=10)
    hndl.add_argument("--migration", type=float, default=5)
    hndl.add_argument("--threat", type=float, default=12)
    sub.add_parser("example")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "detect":
        result = (detect_tree(args.path) if args.path
                  else detect_surface(args.text))
    elif args.cmd == "check":
        raw = (sys.stdin.read() if args.spec == "-"
               else Path(args.spec).read_text(encoding="utf-8"))
        result = audit(json.loads(raw))
    elif args.cmd == "mutate":
        result = mutation_sweep(args.parameter_set)
    elif args.cmd == "wycheproof":
        result = wycheproof_gate(json.loads(
            Path(args.file).read_text(encoding="utf-8")))
    elif args.cmd == "tvla":
        data = json.loads(Path(args.file).read_text(
            encoding="utf-8"))
        result = tvla(data.get("a"), data.get("b"),
                      data.get("threshold", 4.5))
    elif args.cmd == "probes":
        result = hybrid_downgrade_probes()
    elif args.cmd == "cbom":
        result = cbom_readiness(json.loads(
            Path(args.file).read_text(encoding="utf-8")))
    elif args.cmd == "probes-tls":
        result = tls_ssh_probe_plan()
    elif args.cmd == "hndl":
        result = hndl_score(args.lifetime, args.migration,
                            args.threat)
    elif args.cmd == "formal":
        result = formal_checklist()
    elif args.cmd == "faults":
        result = fault_plan()
    elif args.cmd == "example":
        result = audit(example())
    else:
        result = self_test()
    print(json.dumps(result, indent=2, default=str))
    if args.cmd == "check":
        return 0 if result["verdict"] != "fail" else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
