#!/usr/bin/env python3
"""Adversarial peer review: try to kill a finding before triage does.

Sits on top of validation_gate.py. The gate checks the record is
complete and in scope. This review attacks the claim itself:

  scope              target passes scopeguard (via the gate)
  gate               validation_gate has no blocking reasons
  reproduction       an independent second run is recorded, by someone
                     or something other than the first run
  negative control   the control is concrete and stayed inert
  impact             demonstrated, not speculative wording
  severity           claimed severity is preserved verbatim; the
                     gate never overwrites or downgrades it. It
                     flags evidence gaps beside the claim and
                     rejects until the evidence is added
  dupe               dupe check recorded, high dupe risk rejected
  chain              kill-list classes need a demonstrated chain
  evidence integrity SHA-256 in the record matches the file on disk,
                     when hashes are provided

Finding fields beyond the gate's: author, reproduced_by,
independent_reproduction (text or true), reproduction_result,
dupe_risk (low/medium/high or 0-10), evidence_hashes
({path: sha256}) or evidence items as {"path": ..., "sha256": ...}.

Structured evidence beats keyword guessing where it exists:

  impact_quantification  {"funds_at_risk": number (USD-ish, >= 0),
                          "users_affected": int >= 0,
                          "privilege_gained": "none" | "own-account"
                            | "user" | "merchant" | "support"
                            | "admin" | "owner" | "rce",
                          "persistence": bool | "none" | "session"
                            | "persistent"}
                         Absent blocks a critical claim and is
                         noted below that. Present but empty,
                         mistyped, or all-zero under a high/critical
                         claim fails: that is an overclaim in
                         numbers, not just in prose.
  negative_control       text, or {"action": ..., "expected": ...,
                         "observed": ..., "inert": true}. The
                         structured form must name the action and
                         the observed result, and inert must be
                         literally true.
  evidence hashes        must be 64 hex chars and match the file.
High and Critical claims must carry the structured forms, not
prose: impact_quantification, negative_control as an object,
reproduction_record {"command", "exit_code", "output_sha256"},
and dupe_check {"top_score", "band", "neighbours",
"differentiated_root_cause"} from machine/dupe_predict.py. A
likely-dupe band without a written root-cause difference fails.
Legacy prose still passes below High, where the stakes are lower.
Program fields: fee_status (free/fee/stake/unknown), fee_decision,
severity_basis (cite the clause of the specific program Jesse
chooses), and mitigations_considered (what already limits the
impact and why the finding survives it). Severity calibration is
independent-researcher generic: structured impact quantification,
Impact x Likelihood reasoning, negative control, reproduction
record, and dupe check. No auditor-firm or platform severity caps
are enforced here; the chosen program's own terms are cited in
severity_basis when Jesse picks a target.

Usage:
  peer_review.py check findings.json --scope scope.txt [--json]
  peer_review.py self-test

Exit codes: 0 every finding passes, 1 at least one rejected,
2 bad input. Stdlib only, no network.
"""

import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validation_gate  # noqa: E402
from scopeguard import Scope, ScopeError  # noqa: E402

SPECULATIVE = ("could lead", "might allow", "potentially", "in theory",
               "may allow", "would allow an attacker to possibly",
               "hypothetically")
INERT_MARKERS = ("401", "403", "404", "denied", "rejected", "reverts",
                 "reverted", "unchanged", "blocked", "refused",
                 "not returned", "only shows", "stayed", "inert",
                 "no change", "fails", "failed")
STRONG_IMPACT = ("funds", "drained", "stolen", "account takeover",
                 "takeover", "remote code", "rce", "other users",
                 "victim", "admin access", "private data",
                 "withdraw", "minted", "bypassed authentication",
                 "invariant", "accounting", "insolvency",
                 "bad debt")
MEDIUM_IMPACT = ("own account", "self", "limited", "one record",
                 "metadata", "email address", "username")
CLAUSE_MARKERS = ("clause", "table", "impact list", "vrt", "cvss",
                  "criteria", "guideline", "readme", "severity matrix",
                  "program rule", "% of", "funds at risk")
SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2,
                 "high": 3, "critical": 4}
# Generic Impact x Likelihood reasoning: (impact, likelihood) -> tier.
IMPACT_LIKELIHOOD_MATRIX = {
    ("high", "high"): "high",
    ("high", "medium"): "high",
    ("high", "low"): "medium",
    ("medium", "high"): "high",
    ("medium", "medium"): "medium",
    ("medium", "low"): "low",
    ("low", "high"): "medium",
    ("low", "medium"): "low",
    ("low", "low"): "informational",
}


def _check(name, verdict, detail):
    return {"check": name, "verdict": verdict, "detail": detail}


def _evidence_paths(finding):
    paths, hashes = [], {}
    for item in finding.get("evidence") or []:
        if isinstance(item, dict):
            path = str(item.get("path", "")).strip()
            if path:
                paths.append(path)
                if item.get("sha256"):
                    hashes[path] = str(item["sha256"]).lower()
        elif str(item).strip():
            paths.append(str(item).strip())
    for path, digest in (finding.get("evidence_hashes") or {}).items():
        hashes[str(path)] = str(digest).lower()
    return paths, hashes


def _gate_finding(finding):
    """validation_gate expects evidence as plain paths; normalize."""
    paths, _hashes = _evidence_paths(finding)
    normalized = dict(finding)
    normalized["evidence"] = paths
    control = finding.get("negative_control")
    if isinstance(control, dict):
        normalized["negative_control"] = " ".join(
            str(control.get(k, "")) for k in
            ("action", "expected", "observed")).strip()
    return normalized


PRIVILEGE_LEVELS = {"none": 0, "own-account": 0, "self": 0,
                    "user": 1, "merchant": 2, "support": 3,
                    "admin": 4, "owner": 5, "rce": 6, "system": 6}
PERSISTENCE_LEVELS = {"none": 0, "session": 1, "persistent": 2}


def parse_impact_quantification(finding):
    """Return (parsed dict or None, problems list, present bool).

    Absent is not a problem here; the caller decides warn vs fail.
    Present-but-empty or mistyped is always a problem: a structured
    field that says nothing is worse than no field, because it
    looks checked.
    """
    raw = finding.get("impact_quantification")
    if raw is None:
        return None, [], False
    if not isinstance(raw, dict) or not raw:
        return None, ["impact_quantification is present but empty; "
                      "fill funds_at_risk, users_affected, "
                      "privilege_gained, persistence, or drop it"], True
    problems, parsed = [], {}
    funds = raw.get("funds_at_risk")
    if funds is not None:
        if isinstance(funds, bool) or not isinstance(funds, (int, float)) \
                or funds < 0:
            problems.append("funds_at_risk must be a number >= 0")
        else:
            parsed["funds_at_risk"] = float(funds)
    users = raw.get("users_affected")
    if users is not None:
        if isinstance(users, bool) or not isinstance(users, int) \
                or users < 0:
            problems.append("users_affected must be an integer >= 0")
        else:
            parsed["users_affected"] = users
    privilege = raw.get("privilege_gained")
    if privilege is not None:
        key = str(privilege).strip().lower()
        if key not in PRIVILEGE_LEVELS:
            problems.append(
                "privilege_gained must be one of "
                + ", ".join(sorted(PRIVILEGE_LEVELS)))
        else:
            parsed["privilege_gained"] = key
    persistence = raw.get("persistence")
    if persistence is not None:
        if isinstance(persistence, bool):
            parsed["persistence"] = "persistent" if persistence \
                else "none"
        elif str(persistence).strip().lower() in PERSISTENCE_LEVELS:
            parsed["persistence"] = str(persistence).strip().lower()
        else:
            problems.append("persistence must be a bool or one of "
                            "none/session/persistent")
    if not parsed and not problems:
        problems.append("impact_quantification carries none of "
                        "funds_at_risk, users_affected, "
                        "privilege_gained, persistence")
    return (parsed or None), problems, True


def quantified_strength(parsed):
    """0 nothing demonstrated, 1 limited, 2 strong. Numbers only."""
    if not parsed:
        return 0
    funds = parsed.get("funds_at_risk", 0)
    users = parsed.get("users_affected", 0)
    privilege = PRIVILEGE_LEVELS.get(
        parsed.get("privilege_gained", "none"), 0)
    if funds > 0 or users > 100 or privilege >= 4:
        return 2
    if users > 1 or privilege >= 1:
        return 1
    return 0


def evidence_read(finding):
    """What the recorded evidence alone reads as. Advisory only:
    this never replaces the claimed severity."""
    parsed, problems, present = parse_impact_quantification(finding)
    if present and parsed and not problems:
        strength = quantified_strength(parsed)
        if strength == 2:
            return "high-or-critical, defer to program criteria"
        if strength == 1:
            return "medium at most on the quantified impact"
        return "low or informational on the quantified impact"
    impact = str(finding.get("impact", "")).lower()
    if any(marker in impact for marker in STRONG_IMPACT):
        return "high-or-critical, defer to program criteria"
    if any(marker in impact for marker in MEDIUM_IMPACT):
        return "medium at most on the demonstrated impact"
    return "low or informational on the demonstrated impact"


def suggested_severity(finding):
    """Claimed severity wins, always. A gate that rewrites High
    to Low because its keyword read missed the impact (an
    accounting invariant violation, say) buries real findings.
    The evidence read rides along as a separate advisory note;
    it is never a replacement severity."""
    claimed = str(finding.get("severity", "")).strip().lower()
    if claimed in SEVERITY_RANK:
        return (f"{claimed} (claimed, preserved; gate does not "
                "overwrite severity)")
    return evidence_read(finding)


def calibration_checks(finding, severity):
    """Generic Impact x Likelihood calibration, unbranded.

    Optional impact_level/likelihood_level fields are checked
    against the generic matrix. No firm or platform cap classes
    are enforced; program-specific terms belong in
    severity_basis for the target Jesse chooses.
    """
    impact_level = str(finding.get("impact_level", "")).strip().lower()
    likelihood_level = str(
        finding.get("likelihood_level", "")).strip().lower()
    if not impact_level and not likelihood_level:
        return [], None
    if impact_level not in ("high", "medium", "low") or \
            likelihood_level not in ("high", "medium", "low"):
        return [_check(
            "severity-matrix", "fail",
            "impact_level and likelihood_level must both be "
            "high, medium, or low to score Impact x Likelihood")], None
    tier = IMPACT_LIKELIHOOD_MATRIX[(impact_level, likelihood_level)]
    if severity in SEVERITY_RANK and \
            SEVERITY_RANK[severity] > SEVERITY_RANK[tier]:
        # Advisory only. The matrix is a reasoning aid, not a cap:
        # it flags the gap, it never rewrites claimed severity.
        return [_check(
            "severity-matrix", "warn",
            f"claimed {severity} preserved; Impact {impact_level} "
            f"x Likelihood {likelihood_level} reads {tier} as an "
            "advisory note only, not a cap. Add evidence for the "
            "stronger impact or likelihood")], tier
    return [_check(
        "severity-matrix", "pass",
        f"Impact {impact_level} x Likelihood {likelihood_level} "
        f"= {tier}, claim within it")], tier


def review_finding(finding, scope, base_dir):
    """Return {title, verdict, checks, suggested_severity}."""
    base_dir = Path(base_dir)
    if not isinstance(finding, dict):
        return {"title": "<invalid>", "verdict": "REJECT",
                "checks": [_check("shape", "fail",
                                  "finding is not an object")],
                "severity": "defer to triage",
                "claimed_severity": "defer to triage",
                "severity_preserved": True,
                "evidence_read": "defer to triage",
                "suggested_severity": "defer to triage",
                "matrix_tier": None}
    checks = []

    target = str(finding.get("target", "")).strip()
    if target:
        decision = scope.check(target)
        checks.append(_check(
            "scope", "pass" if decision.allowed else "fail",
            decision.reason if not decision.allowed
            else "target inside scope"))
    else:
        checks.append(_check("scope", "fail", "no target recorded"))

    reasons = validation_gate.check_finding(_gate_finding(finding),
                                            scope, base_dir)
    checks.append(_check(
        "validation-gate", "fail" if reasons else "pass",
        "; ".join(reasons) if reasons else "gate clean"))

    severity_early = str(finding.get("severity", "")).strip().lower()
    author = str(finding.get("author", "")).strip().lower()
    reproduced_by = str(finding.get("reproduced_by", "")).strip().lower()
    independent = finding.get("independent_reproduction")
    result = str(finding.get("reproduction_result", "")).strip()
    if independent and (not author or not reproduced_by
                        or author != reproduced_by):
        checks.append(_check("independent-reproduction", "pass",
                             "second run recorded"
                             + (f": {result}" if result else "")))
    elif independent and author and author == reproduced_by:
        checks.append(_check(
            "independent-reproduction", "fail",
            "reproduced_by is the author; that is a rerun, "
            "not an independent reproduction"))
    else:
        checks.append(_check(
            "independent-reproduction", "fail",
            "no independent reproduction recorded "
            "(set independent_reproduction and reproduced_by)"))

    record = finding.get("reproduction_record")
    if severity_early in ("high", "critical"):
        problems = []
        if not isinstance(record, dict):
            problems.append(
                "reproduction_record {command, exit_code, "
                "output_sha256} required for high/critical claims")
        else:
            if not str(record.get("command", "")).strip():
                problems.append("reproduction_record.command missing")
            if record.get("exit_code") != 0:
                problems.append(
                    "reproduction_record.exit_code must be 0; a "
                    "failing PoC is not a reproduction")
            if not re.fullmatch(r"[0-9a-f]{64}", str(
                    record.get("output_sha256", "")).lower()):
                problems.append(
                    "reproduction_record.output_sha256 must be the "
                    "64-hex hash of the PoC output")
        checks.append(_check(
            "reproduction-record", "fail" if problems else "pass",
            "; ".join(problems) if problems else
            "reproduction command, exit code, and output hash "
            "recorded"))
    elif isinstance(record, dict):
        checks.append(_check("reproduction-record", "pass",
                             "reproduction record present"))

    control_raw = finding.get("negative_control")
    if isinstance(control_raw, dict):
        action = str(control_raw.get("action", "")).strip()
        observed = str(control_raw.get("observed", "")).strip()
        if action and observed and control_raw.get("inert") is True:
            checks.append(_check(
                "negative-control", "pass",
                f"structured control stayed inert: {observed}"))
        else:
            checks.append(_check(
                "negative-control", "fail",
                "structured negative control needs action, "
                "observed, and inert=true; a control that fired "
                "or was never observed proves nothing"))
    elif str(finding.get("severity", "")).strip().lower() in (
            "high", "critical") and control_raw:
        checks.append(_check(
            "negative-control", "fail",
            "high/critical claims need the structured negative "
            "control {action, expected, observed, inert: true}; "
            "prose controls are too easy to word around"))
    else:
        control = str(control_raw or "").strip()
        lowered = control.lower()
        if len(control) >= 20 and \
                any(m in lowered for m in INERT_MARKERS):
            checks.append(_check("negative-control", "pass",
                                 "concrete control, stayed inert"))
        elif control:
            checks.append(_check(
                "negative-control", "fail",
                "control is vague; say what was tried and the inert "
                "result (status code, revert, unchanged state), or "
                "use the structured {action, observed, inert} form"))
        else:
            checks.append(_check("negative-control", "fail",
                                 "no negative control recorded"))

    impact = str(finding.get("impact", "")).strip()
    speculative = [s for s in SPECULATIVE if s in impact.lower()]
    demonstrated = any(m in impact.lower() for m in STRONG_IMPACT) or \
        any(word in impact.lower() for word in
            ("returned", "shown", "changed", "credited", "executed",
             "read", "modified", "deleted"))
    if speculative and not demonstrated:
        checks.append(_check(
            "impact", "fail",
            f"impact is speculative ({', '.join(speculative)}); "
            "demonstrate it or drop the claim"))
    elif impact:
        checks.append(_check("impact", "pass",
                             "impact stated as demonstrated"))
    else:
        checks.append(_check("impact", "fail", "no impact recorded"))

    severity = str(finding.get("severity", "")).strip().lower()
    parsed_q, q_problems, q_present = \
        parse_impact_quantification(finding)
    if not q_present and severity in ("critical", "high"):
        checks.append(_check(
            "impact-quantification", "fail",
            f"{severity} claim with no structured "
            "impact_quantification; quantify funds_at_risk, "
            "users_affected, privilege_gained, persistence. "
            f"Claimed {severity} is preserved, not downgraded"))
    elif not q_present:
        # Legacy records predate the structured field; absence is
        # noted, not blocked, below critical. Present-but-empty
        # still fails below.
        checks.append(_check(
            "impact-quantification", "pass",
            "no structured impact_quantification recorded "
            "(required for high/critical claims; add funds_at_risk, "
            "users_affected, privilege_gained, persistence)"))
    elif q_problems:
        checks.append(_check("impact-quantification", "fail",
                             "; ".join(q_problems)))
    elif severity in ("critical", "high") and \
            quantified_strength(parsed_q) == 0:
        checks.append(_check(
            "impact-quantification", "fail",
            f"quantified impact is zero/none ({parsed_q}) under a "
            f"{severity} claim; evidence gap, not a downgrade. "
            "Quantify real funds, users, or privilege; claimed "
            f"{severity} stays as recorded"))
    elif severity == "critical" and parsed_q and not (
            parsed_q.get("funds_at_risk", 0) > 0
            or parsed_q.get("users_affected", 0) > 1000
            or PRIVILEGE_LEVELS.get(
                parsed_q.get("privilege_gained", "none"), 0) >= 4):
        checks.append(_check(
            "impact-quantification", "fail",
            f"quantified impact ({parsed_q}) has no critical-scale "
            "funds, users (>1000), or admin/RCE privilege; "
            "demonstrate more. Claimed critical is preserved, "
            "the gate does not rewrite it to high"))
    elif severity == "critical" and \
            quantified_strength(parsed_q) == 1:
        checks.append(_check(
            "impact-quantification", "fail",
            f"quantified impact ({parsed_q}) reads limited "
            "against a critical claim; demonstrate more. "
            "Claimed critical is preserved, not downgraded"))
    else:
        checks.append(_check(
            "impact-quantification", "pass",
            f"quantified impact recorded: {parsed_q}"))

    suggestion = suggested_severity(finding)
    if severity in ("critical", "high"):
        # Structured numbers can carry the claim, but prose that
        # only demonstrates own-account impact contradicts them.
        medium_only = any(m in impact.lower() for m in MEDIUM_IMPACT) \
            and not any(m in impact.lower() for m in STRONG_IMPACT)
        strong = any(m in impact.lower() for m in STRONG_IMPACT) or \
            (q_present and not q_problems and not medium_only
             and quantified_strength(parsed_q) == 2)
        if strong and str(finding.get("severity_basis", "")).strip():
            checks.append(_check("severity", "pass",
                                 f"{severity} matches demonstrated impact"))
        else:
            checks.append(_check(
                "severity", "fail",
                f"claimed {severity} preserved; demonstrated "
                f"impact evidence is thin (advisory read: "
                f"{evidence_read(finding)}). Add stronger impact "
                "evidence; the gate does not overwrite severity"))
    elif severity and severity != "defer to triage":
        checks.append(_check("severity", "pass",
                             f"claimed {severity}, no overclaim detected"))
    else:
        checks.append(_check("severity", "pass",
                             "severity deferred to triage"))

    matrix_checks, matrix_tier = calibration_checks(finding, severity)
    checks.extend(matrix_checks)
    # matrix_tier is advisory metadata only; it never caps or
    # rewrites the claimed severity in the suggestion.

    dupe_risk = finding.get("dupe_risk")
    high_dupe = (isinstance(dupe_risk, str)
                 and dupe_risk.strip().lower() == "high") or \
        (isinstance(dupe_risk, (int, float))
         and not isinstance(dupe_risk, bool) and dupe_risk >= 8)
    if finding.get("dupe_checked") is not True:
        checks.append(_check("dupe", "fail", "dupe check not recorded"))
    elif high_dupe:
        checks.append(_check(
            "dupe", "fail",
            "dupe risk is high; differentiate from the known report "
            "or drop it"))
    else:
        dupe_check = finding.get("dupe_check")
        if severity in ("high", "critical") and not isinstance(
                dupe_check, dict):
            checks.append(_check(
                "dupe", "fail",
                "high/critical claims need structured dupe_check "
                "from machine/dupe_predict.py: top_score, band, "
                "neighbours, differentiated_root_cause"))
        elif isinstance(dupe_check, dict):
            top_score = dupe_check.get("top_score")
            band = str(dupe_check.get("band", "")).strip().lower()
            neighbours = dupe_check.get("neighbours")
            difference = str(dupe_check.get(
                "differentiated_root_cause", "")).strip()
            problems = []
            if not isinstance(top_score, (int, float)) or isinstance(
                    top_score, bool) or not 0 <= top_score <= 1:
                problems.append("top_score must be a number in [0, 1]")
            if band not in ("likely-dupe", "possible-dupe",
                            "weak-overlap", "likely-novel"):
                problems.append("band must come from dupe_predict.py")
            if not isinstance(neighbours, list) or not neighbours:
                problems.append("neighbours must list the closest "
                                "known patterns checked")
            if (band == "likely-dupe"
                    or (isinstance(top_score, (int, float))
                        and top_score >= 0.55)) and len(difference) < 20:
                problems.append(
                    "likely-dupe neighbour without a written "
                    "root-cause difference; differentiate or park it")
            checks.append(_check(
                "dupe", "fail" if problems else "pass",
                "; ".join(problems) if problems else
                f"semantic dupe check recorded: top {top_score} "
                f"({band}), {len(neighbours)} neighbour(s) diffed"))
        else:
            checks.append(_check("dupe", "pass",
                                 "dupe check recorded"))

    text = " ".join(str(finding.get(k, "")) for k in
                    ("title", "impact", "class", "type")).lower()
    chained = str(finding.get("chained_impact", "")).strip()
    kill_hit = None
    for label, needles in validation_gate.KILL_LIST:
        if any(n in text for n in needles):
            kill_hit = label
            break
    if kill_hit and not chained:
        checks.append(_check("chain", "fail",
                             f"kill-list standalone: {kill_hit}"))
    elif kill_hit:
        checks.append(_check("chain", "pass",
                             f"{kill_hit} chained to: {chained}"))
    else:
        checks.append(_check("chain", "pass", "not a kill-list class"))

    _paths, hashes = _evidence_paths(finding)
    if not hashes:
        checks.append(_check(
            "evidence-integrity", "warn",
            "no evidence hashes recorded; add evidence_hashes so the "
            "package can be verified later"))
    else:
        bad = []
        for path, expected in sorted(hashes.items()):
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                bad.append(f"{path}: sha256 is not 64 hex chars")
                continue
            candidate = Path(path)
            if not candidate.is_absolute():
                candidate = base_dir / candidate
            if not candidate.is_file():
                bad.append(f"{path}: file missing")
            elif hashlib.sha256(candidate.read_bytes()).hexdigest() \
                    != expected:
                bad.append(f"{path}: sha256 mismatch")
        checks.append(_check(
            "evidence-integrity", "fail" if bad else "pass",
            "; ".join(bad) if bad else
            f"{len(hashes)} evidence hash(es) match"))

    platform = str(finding.get("platform", "")).strip().lower()
    fee_status = str(finding.get("fee_status", "")).strip().lower()
    if fee_status in ("fee", "stake") and not str(
            finding.get("fee_decision", "")).strip():
        checks.append(_check(
            "platform-fee", "fail",
            f"platform {platform or 'unnamed'} charges hunters "
            f"({fee_status}) and no owner fee decision is recorded"))
    elif fee_status == "unknown":
        checks.append(_check(
            "platform-fee", "fail",
            "fee status unverified; unstated fee is not proof of $0, "
            "verify program terms before report"))
    elif platform or fee_status:
        checks.append(_check(
            "platform-fee", "pass",
            f"fee status {fee_status or 'not recorded'}"
            + (f" on {platform}" if platform else "")))


    basis = str(finding.get("severity_basis", "")).strip().lower()
    if severity in ("critical", "high"):
        if basis and any(m in basis for m in CLAUSE_MARKERS):
            checks.append(_check("severity-basis", "pass",
                                 "basis cites program criteria"))
        else:
            checks.append(_check(
                "severity-basis", "fail",
                "severity_basis must cite the program clause, table, "
                "impact list, VRT, or CVSS line it rests on"))
        mitigations = str(finding.get("mitigations_considered",
                                      "")).strip()
        if len(mitigations) >= 20:
            checks.append(_check("mitigations", "pass",
                                 "existing mitigations addressed"))
        else:
            checks.append(_check(
                "mitigations", "fail",
                "record mitigations_considered: rate limits, caps, "
                "timelocks, or guards that limit impact, and why "
                "the finding survives them"))

    verdict = "REJECT" if any(c["verdict"] == "fail" for c in checks) \
        else "PASS"
    return {"title": str(finding.get("title", "<untitled>")),
            "verdict": verdict, "checks": checks,
            "severity": severity or "defer to triage",
            "claimed_severity": severity or "defer to triage",
            "severity_preserved": True,
            "evidence_read": evidence_read(finding),
            "suggested_severity": suggestion,
            "matrix_tier": matrix_tier}


def review_findings(findings, scope, base_dir):
    return [review_finding(f, scope, base_dir) for f in findings]


def cmd_check(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    findings_path = Path(argv[1])
    scope_path = None
    if "--scope" in argv:
        idx = argv.index("--scope")
        if idx + 1 < len(argv):
            scope_path = argv[idx + 1]
    if not scope_path:
        print("error: --scope scope.txt is required", file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(scope_path)
        findings = validation_gate.load_findings(findings_path)
    except (OSError, ValueError, ScopeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    results = review_findings(findings, scope,
                              findings_path.resolve().parent)
    passed = sum(1 for r in results if r["verdict"] == "PASS")
    if "--json" in argv:
        print(json.dumps({"passed": passed,
                          "rejected": len(results) - passed,
                          "results": results}, indent=2))
    else:
        for result in results:
            print(f"[{result['verdict']}] {result['title']}")
            for check in result["checks"]:
                if check["verdict"] != "pass":
                    print(f"  {check['verdict'].upper()} "
                          f"{check['check']}: {check['detail']}")
        print(f"peer review: {passed}/{len(results)} pass")
    return 0 if passed == len(results) else 1


def cmd_self_test():
    with tempfile.TemporaryDirectory(prefix="gg-peer-") as tmp:
        work = Path(tmp)
        evidence = work / "evidence.txt"
        evidence.write_text("attacker read victim invoice 1002\n",
                            encoding="utf-8")
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
        scope = Scope.from_text("*.example.test\n")
        good = {
            "title": "Cross-account invoice read (dummy lab)",
            "target": "https://api.example.test/invoices/1002",
            "author": "hunter-a",
            "reproduced_by": "hunter-b",
            "independent_reproduction": True,
            "reproduction_result": "second account pair, same 200",
            "reproduction": ["login as attacker", "GET /invoices/1002"],
            "negative_control": {
                "action": "GET own invoice list as attacker; "
                          "logged-out GET /invoices/1002",
                "expected": "only attacker rows; 401 logged out",
                "observed": "only attacker rows; logged-out 401",
                "inert": True},
            "reproduction_record": {
                "command": "python3 poc.py --invoice 1002",
                "exit_code": 0,
                "output_sha256": hashlib.sha256(
                    b"victim invoice 1002 returned\n").hexdigest()},
            "evidence": ["evidence.txt"],
            "evidence_hashes": {"evidence.txt": digest},
            "dupe_checked": True,
            "dupe_note": "dupe-index searched, no match",
            "dupe_risk": "low",
            "dupe_check": {
                "top_score": 0.21, "band": "weak-overlap",
                "neighbours": [{"id": "cbh-hunt-idor",
                                "score": 0.21,
                                "reason": "same class, different "
                                          "component"}],
                "differentiated_root_cause": "missing tenant check "
                    "on invoice export, not the profile endpoint"},
            "impact": "victim invoice body returned to attacker account",
            "impact_quantification": {
                "funds_at_risk": 0, "users_affected": 5000,
                "privilege_gained": "user", "persistence": "none"},
            "severity": "high",
            "severity_basis": "other users private data, program table",
            "mitigations_considered": "rate limit exists but one "
                                      "request already returns the "
                                      "full victim record",
            "platform": "hackerone",
            "fee_status": "free",
        }
        cases = [
            ("strong finding passes", good, "PASS"),
            ("no independent reproduction rejected",
             {**good, "independent_reproduction": False}, "REJECT"),
            ("author reproducing own finding rejected",
             {**good, "reproduced_by": "hunter-a"}, "REJECT"),
            ("vague negative control rejected",
             {**good, "negative_control": "tried stuff, seemed fine"},
             "REJECT"),
            ("speculative impact rejected",
             {**good, "impact": "could lead to data exposure potentially",
              "severity": "defer to triage"}, "REJECT"),
            ("severity overclaim rejected",
             {**good, "impact": "own account email address shown back",
              "severity": "critical"}, "REJECT"),
            ("high dupe risk rejected",
             {**good, "dupe_risk": "high"}, "REJECT"),
            ("kill-list standalone rejected",
             {**good, "title": "Missing security header on api"},
             "REJECT"),
            ("tampered evidence hash rejected",
             {**good, "evidence_hashes": {"evidence.txt": "0" * 64}},
             "REJECT"),
            ("out of scope rejected",
             {**good, "target": "https://evil.test/x"}, "REJECT"),
            ("fee platform without decision rejected",
             {**good, "fee_status": "stake"},
             "REJECT"),
            ("unknown fee rejected",
             {**good, "fee_status": "unknown"}, "REJECT"),
            ("severity basis without clause rejected",
             {**good, "severity_basis": "feels critical"}, "REJECT"),
            ("mitigations not considered rejected",
             {**good, "mitigations_considered": ""}, "REJECT"),
            ("high without structured dupe_check rejected",
             {k: v for k, v in good.items() if k != "dupe_check"},
             "REJECT"),
            ("likely-dupe without root-cause difference rejected",
             {**good, "dupe_check": {
                 "top_score": 0.81, "band": "likely-dupe",
                 "neighbours": [{"id": "known", "score": 0.81}],
                 "differentiated_root_cause": ""}}, "REJECT"),
            ("likely-dupe with root-cause difference passes",
             {**good, "dupe_check": {
                 "top_score": 0.81, "band": "likely-dupe",
                 "neighbours": [{"id": "known", "score": 0.81}],
                 "differentiated_root_cause": "known report is "
                     "profile read; this is invoice export write"}},
             "PASS"),
            ("prose negative control under high rejected",
             {**good, "negative_control": "own list only shows "
              "attacker rows; logged-out returns 401"}, "REJECT"),
            ("missing reproduction record under high rejected",
             {k: v for k, v in good.items()
              if k != "reproduction_record"}, "REJECT"),
            ("failing reproduction record rejected",
             {**good, "reproduction_record": {
                 "command": "python3 poc.py", "exit_code": 1,
                 "output_sha256": "a" * 64}}, "REJECT"),
            ("high without quantification rejected",
             {k: v for k, v in good.items()
              if k != "impact_quantification"}, "REJECT"),
        ]
        failures = 0
        for label, finding, want in cases:
            result = review_finding(finding, scope, work)
            ok = result["verdict"] == want
            print(f"[{'PASS' if ok else 'FAIL'}] {label}"
                  + ("" if ok else f" -- got {result['verdict']}"))
            failures += 0 if ok else 1
        print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")

        structured = [
            ("empty quantification rejected",
             {**good, "impact_quantification": {}}, "REJECT"),
            ("mistyped quantification rejected",
             {**good, "impact_quantification":
              {"funds_at_risk": "lots", "users_affected": -3}},
             "REJECT"),
            ("all-zero quantification under high rejected",
             {**good, "impact_quantification":
              {"funds_at_risk": 0, "users_affected": 1,
               "privilege_gained": "own-account",
               "persistence": False}}, "REJECT"),
            ("limited quantification under critical rejected",
             {**good, "severity": "critical",
              "impact_quantification":
              {"funds_at_risk": 0, "users_affected": 5,
               "privilege_gained": "user",
               "persistence": "session"}}, "REJECT"),
            ("critical without quantification rejected",
             {k: v for k, v in {**good, "severity": "critical"}.items()
              if k != "impact_quantification"}, "REJECT"),
            ("structured negative control passes",
             {**good, "negative_control":
              {"action": "GET own invoice list as attacker",
               "expected": "only attacker rows",
               "observed": "only attacker rows; logged-out 401",
               "inert": True}}, "PASS"),
            ("non-inert structured control rejected",
             {**good, "negative_control":
              {"action": "GET foreign invoice as attacker",
               "expected": "403",
               "observed": "200 with victim body",
               "inert": False}}, "REJECT"),
            ("malformed evidence hash rejected",
             {**good, "evidence_hashes": {"evidence.txt": "xyz"}},
             "REJECT"),
        ]
        structured_failures = 0
        for label, finding, want in structured:
            result = review_finding(finding, scope, work)
            ok = result["verdict"] == want
            print(f"[{'PASS' if ok else 'FAIL'}] {label}"
                  + ("" if ok else f" -- got {result['verdict']}"))
            structured_failures += 0 if ok else 1
        print(f"structured self-test: "
              f"{len(structured) - structured_failures}"
              f"/{len(structured)} PASS")

        calibration_cases = [
            ("matrix mismatch warns, claimed high preserved",
             {**good, "impact_level": "high",
              "likelihood_level": "low"}, "PASS"),
            ("matrix high impact high likelihood passes high",
             {**good, "impact_level": "high",
              "likelihood_level": "high"}, "PASS"),
            ("matrix mismatch warns, claimed medium preserved",
             {**good, "impact_level": "low",
              "likelihood_level": "low",
              "severity": "medium"}, "PASS"),
            ("matrix half-filled rejected",
             {**good, "impact_level": "high"}, "REJECT"),
            ("no matrix fields passes on structured impact",
             dict(good), "PASS"),
            ("firm cap fields ignored, generic claim passes",
             {**good, "severity_caps": {"admin_access_required": True},
              "platform_caps": {"coded_poc": False}}, "PASS"),
        ]
        cap_failures = 0
        for label, finding, want in calibration_cases:
            result = review_finding(finding, scope, work)
            ok = result["verdict"] == want
            print(f"[{'PASS' if ok else 'FAIL'}] {label}"
                  + ("" if ok else f" -- got {result['verdict']}"))
            cap_failures += 0 if ok else 1
        print(f"calibration self-test: "
              f"{len(calibration_cases) - cap_failures}"
              f"/{len(calibration_cases)} PASS")
        return 0 if failures == 0 and structured_failures == 0 \
            and cap_failures == 0 else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] == "check":
        return cmd_check(argv[1:])
    if argv[1] == "self-test":
        return cmd_self_test()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
