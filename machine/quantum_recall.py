#!/usr/bin/env python3
"""Automation recall for quantum vault audits.

One call takes an address, a GitHub repo, or a local path, fetches
the verified source and ABI read-only, infers an audit spec from
evidence in that source, runs the EVM quantum lane and the general
quantum machine, and returns one verdict with the NOT RUN
denominator named. Episodic memory is recalled before the audit
and recorded after it, so a repeat run starts from what the last
run learned instead of from zero.

Read-only by construction: GET requests and local reads only. No
transaction is built, signed, or sent, and there is no submit path.
A fetch that fails is a NOT RUN check with the error named, never
an empty source quietly audited as clean. Spec fields are only set
when the source carries evidence for them; absence of evidence
leaves the check NOT RUN instead of guessing.

Usage:
    quantum_recall.py audit 0x<address> --chain hyperevm
    quantum_recall.py audit owner/repo --episodic mem.jsonl
    quantum_recall.py audit ./contracts --out report.md
    quantum_recall.py self-test
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import episodic_memory  # noqa: E402
import evm_quantum  # noqa: E402
import quantum_audit  # noqa: E402

CHAINS = {
    "ethereum": 1, "mainnet": 1, "optimism": 10, "bsc": 56,
    "polygon": 137, "base": 8453, "arbitrum": 42161,
    "avalanche": 43114, "hyperevm": 999, "hyperliquid": 999,
    "sepolia": 11155111, "qom": 33303,
}
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
REPO_RE = re.compile(r"^(?:https://github\.com/)?"
                     r"([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
SOURCE_SUFFIXES = (".sol", ".rs", ".py", ".ts", ".js", ".go",
                   ".move", ".vy", ".yul")
MAX_FILES = 60
MAX_BYTES = 2_000_000


def _fetch(url, timeout=20):
    request = urllib.request.Request(
        url, headers={"User-Agent": "vulnexgg-quantum-recall",
                      "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return resp.read(MAX_BYTES)


def _chain_id(chain):
    if chain is None:
        return None
    text = str(chain).strip().lower()
    if text.isdigit():
        return int(text)
    if text in CHAINS:
        return CHAINS[text]
    raise ValueError(f"unknown chain {chain!r}; pass a chain id "
                     f"or one of {sorted(CHAINS)}")


def classify_target(target):
    text = str(target).strip()
    if ADDRESS_RE.match(text):
        return {"kind": "address", "address": text.lower()}
    if Path(text).exists():
        return {"kind": "path", "path": text}
    match = REPO_RE.match(text)
    if match and "." not in match.group(1):
        return {"kind": "repo",
                "repo": f"{match.group(1)}/{match.group(2)}"}
    raise ValueError(f"cannot classify target {target!r}: want "
                     "0x address, owner/repo, or existing path")


def fetch_local(path):
    base = Path(path)
    files = [base] if base.is_file() else sorted(
        p for p in base.rglob("*") if p.is_file()
        and p.suffix in SOURCE_SUFFIXES)
    sources, abi = {}, None
    for item in files[:MAX_FILES]:
        try:
            if item.stat().st_size > MAX_BYTES:
                continue
            sources[str(item)] = item.read_text(
                encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
    for item in (base.rglob("*.json") if base.is_dir() else []):
        try:
            doc = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and isinstance(
                doc.get("abi"), list):
            abi = doc["abi"]
            break
        if isinstance(doc, list) and doc and isinstance(
                doc[0], dict) and "type" in doc[0]:
            abi = doc
            break
    return {"sources": sources, "abi": abi,
            "origin": f"local:{path}"}


def fetch_repo(repo, fetcher=None):
    fetcher = fetcher or _fetch
    tree = json.loads(fetcher(
        f"https://api.github.com/repos/{repo}/git/trees/HEAD"
        "?recursive=1"))
    paths = [e["path"] for e in tree.get("tree", [])
             if e.get("type") == "blob"
             and e["path"].endswith(SOURCE_SUFFIXES)][:MAX_FILES]
    sources = {}
    for path in paths:
        raw = fetcher("https://raw.githubusercontent.com/"
                      f"{repo}/HEAD/{path}")
        sources[path] = raw.decode("utf-8", errors="replace")
    return {"sources": sources, "abi": None,
            "origin": f"github:{repo}"}


def fetch_address(address, chain_id, fetcher=None,
                  explorer_api=None):
    """Verified source + ABI, read-only. Sourcify first (no key),
    then an Etherscan-compatible API when one is configured."""
    fetcher = fetcher or _fetch
    errors = []
    if chain_id is not None:
        for match in ("full_match", "partial_match"):
            url = ("https://sourcify.dev/server/repository/"
                   f"contracts/{match}/{chain_id}/{address}/"
                   "metadata.json")
            try:
                doc = json.loads(fetcher(url))
            except Exception as exc:  # noqa: BLE001 - named below
                errors.append(f"sourcify {match}: {exc}")
                continue
            sources = {name: body.get("content", "")
                       for name, body in
                       (doc.get("sources") or {}).items()}
            abi = (doc.get("output") or {}).get("abi")
            if sources:
                return {"sources": sources, "abi": abi,
                        "origin": f"sourcify:{match}"}
            errors.append(f"sourcify {match}: no sources")
    api = explorer_api or os.environ.get("EXPLORER_API_URL", "")
    if api:
        key = os.environ.get("ETHERSCAN_API_KEY", "")
        sep = "&" if "?" in api else "?"
        url = (f"{api}{sep}module=contract&action=getsourcecode"
               f"&address={address}")
        if chain_id is not None and "etherscan.io/v2" in api:
            url += f"&chainid={chain_id}"
        if key:
            url += f"&apikey={key}"
        try:
            doc = json.loads(fetcher(url))
            rows = doc.get("result") or []
            row = rows[0] if rows else {}
            source = row.get("SourceCode") or ""
            abi = None
            try:
                abi = json.loads(row.get("ABI") or "null")
            except ValueError:
                abi = None
            if source:
                if source.startswith("{{"):
                    inner = json.loads(source[1:-1])
                    sources = {n: b.get("content", "") for n, b in
                               (inner.get("sources") or {}).items()}
                else:
                    sources = {row.get("ContractName") or
                               "contract": source}
                return {"sources": sources, "abi": abi,
                        "origin": "explorer-api",
                        "contract_name": row.get("ContractName")}
            errors.append("explorer-api: unverified or empty")
        except Exception as exc:  # noqa: BLE001 - named below
            errors.append(f"explorer-api: {exc}")
    raise LookupError("verified source not fetched: "
                      + "; ".join(errors or
                                  ["no chain id, no explorer api"]))


def _has(text, *patterns):
    return any(re.search(p, text, re.I) for p in patterns)


def infer_spec(text, abi=None):
    """Evidence-based spec inference. A field is set only when the
    source shows it; the evidence map says why. Dangerous explicit
    patterns set the field to the failing value."""
    spec, evidence = {}, {}
    low = text.lower()

    def put(key, value, why):
        spec[key] = value
        evidence[key] = why

    surface = quantum_audit.detect_surface(text)
    params = surface["parameter_sets"]
    if params:
        put("scheme", params[0], f"parameter set {params[0]} named")
    elif "falcon" in low:
        put("scheme", "Falcon-512", "Falcon named, size unstated")
    if _has(text, r"rip-?7212", r"0x0*100\b.*p-?256"):
        put("verifier", "precompile", "RIP-7212 referenced")
        put("precompile", "RIP-7212", "RIP-7212 referenced")
    elif _has(text, r"eip-?8051"):
        put("verifier", "precompile", "EIP-8051 referenced")
        put("precompile", "EIP-8051", "EIP-8051 referenced")
    elif _has(text, r"eip-?8052"):
        put("verifier", "precompile", "EIP-8052 referenced")
        put("precompile", "EIP-8052", "EIP-8052 referenced")
    elif _has(text, r"function\s+verify\w*\s*\(",
              r"falconverify|mldsa.*verify|verify.*mldsa"):
        put("verifier", "solidity", "verifier function in source")
    if _has(text, r"\.length\s*==\s*\d+", r"length\s*!=\s*\d+.*revert",
            r"require\([^)]*\.length"):
        put("exact_length_enforced", True,
            "explicit length check in source")
    elif _has(text, r"signature\[", r"calldataload.*signature"):
        put("exact_length_enforced", False,
            "signature sliced with no length check found")
    if _has(text, r"validateuserop|useroperation|entrypoint"):
        put("aa", "4337", "ERC-4337 surface in source")
    elif _has(text, r"eip-?7702|setcodetx|delegation"):
        put("aa", "7702", "EIP-7702 delegation in source")
    if "block.chainid" in low:
        put("binds_chain_id", True, "block.chainid in source")
    if _has(text, r"entrypoint.*hash|hash.*entrypoint",
            r"userophash"):
        put("binds_entrypoint", True, "entrypoint-bound hash")
    if _has(text, r"nonce"):
        put("binds_nonce", True, "nonce present in source")
    if _has(text, r"either.*leg|any.*signature.*valid|"
                   r"ecrecover.*\|\||\|\|.*verify"):
        put("hybrid", "either", "either-leg acceptance pattern")
    elif _has(text, r"both.*signatures|require.*pq.*&&.*classical",
              r"hybrid.*both"):
        put("hybrid", "both", "both-legs requirement stated")
    if spec.get("aa") == "7702":
        put("classical_key_controls", True,
            "7702 delegation is ECDSA-controlled by design")
    if _has(text, r"upgradeTo|uups|transparentproxy|proxyadmin"):
        put("proxy_admin", "ecdsa",
            "upgradeable proxy present; admin key type unproven, "
            "assumed classical until shown PQ")
    if _has(text, r"rotat\w*key|keyrotation|replacekey"):
        put("key_rotation", True, "key rotation surface")
    if _has(text, r"revok\w*key|keyrevocation|disablekey"):
        put("revocation", True, "key revocation surface")
    if _has(text, r"create2"):
        put("create2_binds_pubkey",
            bool(_has(text, r"salt.*pubkey|pubkey.*salt|"
                            r"keccak256\(.*publickey")),
            "CREATE2 present; salt pubkey binding "
            + ("found" if _has(text, r"salt.*pubkey")
               else "not found"))
    if _has(text, r"paymaster"):
        put("paymaster_can_downgrade",
            bool(_has(text, r"paymaster.*fallback|"
                            r"classical.*paymaster")),
            "paymaster present")
    if _has(text, r"domainseparator|domain_separator|"
                   r"eip712|context.*hash|hash.*context"):
        put("context_bound", True, "domain/context binding found")
    names = []
    if isinstance(abi, list):
        names = [str(e.get("name", "")) for e in abi
                 if isinstance(e, dict)]
    return {"spec": spec, "evidence": evidence,
            "surface": surface, "abi_functions": names}


def run_audit(target, chain=None, episodic_path=None, hunt_id="",
              fetcher=None, explorer_api=None, spec_overrides=None,
              record=True):
    info = classify_target(target)
    chain_id = _chain_id(chain)
    target_key = (info.get("address") or info.get("repo")
                   or info.get("path"))
    if chain_id is not None:
        target_key = f"{target_key}@chain{chain_id}"
    recall = None
    if episodic_path:
        recall = episodic_memory.recall(episodic_path, target_key)
    not_run, fetch_error = [], None
    fetched = {"sources": {}, "abi": None, "origin": "none"}
    try:
        if info["kind"] == "path":
            fetched = fetch_local(info["path"])
        elif info["kind"] == "repo":
            fetched = fetch_repo(info["repo"], fetcher)
        else:
            fetched = fetch_address(info["address"], chain_id,
                                    fetcher, explorer_api)
    except Exception as exc:  # noqa: BLE001 - verdict names it
        fetch_error = str(exc)
        not_run.append("source-fetch")
    text = "\n".join(fetched["sources"].values())
    if not text and not fetch_error:
        fetch_error = "fetch returned no source text"
        not_run.append("source-fetch")
    if fetched.get("abi") is None:
        not_run.append("abi-fetch")
    inferred = infer_spec(text, fetched.get("abi"))
    spec = dict(inferred["spec"])
    spec.update(spec_overrides or {})
    evm = evm_quantum.audit(spec)
    quantum = quantum_audit.audit({
        "surface_text": text[:200000],
        "source_text": text[:200000],
        "artifact": ({"parameter_set": spec["scheme"]}
                     if spec.get("scheme")
                     in quantum_audit.PARAMETER_SETS else None),
        "config": {"classical_fallback_allowed":
                   spec.get("hybrid") == "either"},
    })
    failed = ([f["check"] for f in evm["failed"]]
              + [f"quantum:{c}" for c in quantum["failed_checks"]])
    all_not_run = (not_run + [f"evm:{c}" for c in evm["not_run"]]
                   + [f"quantum:{c}"
                      for c in quantum["checks_not_run"]])
    planned = (2 + len(evm_quantum.CHECKS)
               + quantum["denominator"])
    run_count = planned - len(all_not_run)
    verdict = ("fail" if failed else
               "incomplete" if all_not_run else "pass")
    result = {
        "target": target_key, "kind": info["kind"],
        "chain_id": chain_id, "origin": fetched["origin"],
        "fetch_error": fetch_error,
        "files": sorted(fetched["sources"]),
        "abi_functions": inferred["abi_functions"],
        "surface": inferred["surface"],
        "inferred_spec": spec, "evidence": inferred["evidence"],
        "evm": evm, "quantum_verdict": quantum["verdict"],
        "quantum_failed": quantum["failed_checks"],
        "verdict": verdict, "failed": failed,
        "not_run": all_not_run,
        "denominator": f"{run_count}/{planned} checks run",
        "recall_before": recall,
        "read_only": True, "tx_sent": False, "submitted": False,
    }
    if episodic_path and record:
        episodic_memory.record(
            episodic_path, target_key, "surface",
            f"quantum recall audit via {fetched['origin']}: "
            f"{len(fetched['sources'])} files, surface "
            f"{inferred['surface']['families'] or 'none'}",
            meta={"hunt_id": hunt_id}, hunt_id=hunt_id)
        episodic_memory.record(
            episodic_path, target_key,
            "finding" if failed else "open_thread",
            f"verdict {verdict}, denominator "
            f"{result['denominator']}, failed {failed or 'none'}, "
            f"not_run {all_not_run}",
            meta={"hunt_id": hunt_id}, hunt_id=hunt_id)
        result["recorded"] = True
    return result


def render_markdown(result):
    lines = [f"# Quantum recall audit: {result['target']}", "",
             f"Verdict: {result['verdict']} "
             f"({result['denominator']})",
             f"Origin: {result['origin']}, read-only, "
             "no transaction sent, nothing submitted.", ""]
    if result["fetch_error"]:
        lines += [f"Fetch error: {result['fetch_error']}", ""]
    if result["recall_before"] and \
            result["recall_before"]["episodes"]:
        lines += ["## Recall before this run",
                  f"Episodes: "
                  f"{result['recall_before']['episodes']}",
                  "Do not repeat: "
                  + ("; ".join(result["recall_before"]
                               ["do_not_repeat"]) or "none"), ""]
    lines += ["## Failed checks"]
    lines += [f"- {name}" for name in result["failed"]] or ["- none"]
    lines += ["", "## NOT RUN"]
    lines += [f"- {name}" for name in result["not_run"]] or ["- none"]
    lines += ["", "## Inferred spec evidence"]
    lines += [f"- {k}: {v}" for k, v in
              sorted(result["evidence"].items())] or ["- none"]
    return "\n".join(lines) + "\n"


def self_test():
    import tempfile
    vuln = ("contract V { function verifyFalcon(bytes sig) "
            "public { require(sig[0] != 0); } "
            "address p = RIP7212; } // falcon vault eip-7702 "
            "delegation, either leg valid")
    safe = ("contract V { // ML-DSA-44 hybrid both signatures "
            "function verify(bytes sig) public { "
            "require(sig.length == 2420); } "
            "bytes32 h = keccak256(abi.encode(block.chainid, "
            "nonce, domainSeparator)); function validateUserOp() "
            "public {} function rotateKey() public {} "
            "function revokeKey() public {} }")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "V.sol").write_text(vuln)
        mem = str(base / "mem.jsonl")
        first = run_audit(str(base), episodic_path=mem)
        assert first["verdict"] == "fail", first
        assert first["recall_before"]["episodes"] == 0
        second = run_audit(str(base), episodic_path=mem)
        assert second["recall_before"]["episodes"] == 2
        (base / "V.sol").write_text(safe)
        third = run_audit(str(base))
        assert "evm:verifier_exact_length" not in third["not_run"]
        assert third["denominator"].endswith("checks run")
        missing = run_audit("0x" + "11" * 20, chain=999,
                            fetcher=lambda url: (_ for _ in ()).throw(
                                LookupError("offline")))
        assert missing["verdict"] == "incomplete"
        assert "source-fetch" in missing["not_run"]
        assert missing["tx_sent"] is False
    return {"ok": True, "verdicts": ["fail", "incomplete"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    audit = sub.add_parser("audit")
    audit.add_argument("target")
    audit.add_argument("--chain")
    audit.add_argument("--episodic")
    audit.add_argument("--hunt-id", default="")
    audit.add_argument("--explorer-api")
    audit.add_argument("--spec-json",
                       help="JSON spec overrides, merged last")
    audit.add_argument("--out", help="write markdown report here")
    audit.add_argument("--no-record", action="store_true")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test(), indent=2))
        return 0
    result = run_audit(
        args.target, chain=args.chain,
        episodic_path=args.episodic, hunt_id=args.hunt_id,
        explorer_api=args.explorer_api,
        spec_overrides=(json.loads(args.spec_json)
                        if args.spec_json else None),
        record=not args.no_record)
    if args.out:
        Path(args.out).write_text(render_markdown(result),
                                  encoding="utf-8")
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["verdict"] != "fail" else 1


if __name__ == "__main__":
    raise SystemExit(main())
