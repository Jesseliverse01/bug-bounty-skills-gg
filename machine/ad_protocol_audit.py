#!/usr/bin/env python3
"""AD and Windows protocol audit: detection only.

Own-written from public protocol-hardening knowledge; the
surface list (SMB, LDAP, Kerberos, NTLM, name-resolution
fallbacks) follows the protocol coverage of
TheManticoreProject/Manticore (MIT, attribution in
LICENSES.md; no code or text copied).

This module grades observed configuration. It does not relay,
forge tickets, roast accounts, extract NTDS, poison name
resolution, or authenticate anywhere. Input is a spec of what
was already observed in scope, or recon text already in hand.
Missing evidence is NOT RUN, never a pass.

Usage:
  ad_protocol_audit.py audit spec.json
  ad_protocol_audit.py scan recon.txt
  ad_protocol_audit.py auto bundle.json
  ad_protocol_audit.py self-test
"""
import argparse
import json
import re
import sys

CHECKS = (
    "smb-signing", "smb1", "ldap-signing", "ldap-channel-binding",
    "ldap-anonymous-bind", "kerberos-preauth", "kerberos-encryption",
    "ntlm-version", "name-resolution-fallback", "epa",
    "delegation", "relay-chain",
)

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _finding(check, band, host, evidence, impact):
    return {"check": check, "band": band, "host": host,
            "evidence": evidence, "impact": impact,
            "level": "potential",
            "proof_needed": "observed configuration from an "
                            "in-scope host; no relay, roasting, "
                            "forging, or extraction performed"}


def _bool(value):
    return value if isinstance(value, bool) else None


def audit_spec(spec):
    """Grade an observed AD/Windows configuration spec.

    spec: {"hosts": [{"host": name,
      "smb": {"signing_required": bool, "smb1_enabled": bool},
      "ldap": {"signing_required": bool,
               "channel_binding": "never|when_supported|always",
               "anonymous_bind": bool},
      "kerberos": {"rc4_enabled": bool, "accounts": [
          {"name": str, "preauth_required": bool, "spn": bool,
           "privileged": bool,
           "encryption_types": ["aes256", "rc4", ...]}]},
      "ntlm": {"ntlmv1_enabled": bool, "epa_required": bool},
      "name_resolution": {"llmnr_enabled": bool,
                          "nbtns_enabled": bool},
      "delegation": {"unconstrained": [names],
                     "constrained_to_any": [names]}}]}
    """
    spec = spec or {}
    hosts = spec.get("hosts") or []
    findings, run, not_run = [], set(), []

    def mark(check, host, observed):
        if observed:
            run.add(check)
        else:
            not_run.append({"check": check, "host": host,
                            "reason": "not observed in spec"})

    relay_legs = {}
    for entry in hosts:
        host = entry.get("host", "unknown")
        legs = relay_legs.setdefault(host, set())
        smb = entry.get("smb") or {}
        ldap = entry.get("ldap") or {}
        kerb = entry.get("kerberos") or {}
        ntlm = entry.get("ntlm") or {}
        naming = entry.get("name_resolution") or {}
        deleg = entry.get("delegation") or {}

        signing = _bool(smb.get("signing_required"))
        mark("smb-signing", host, signing is not None)
        if signing is False:
            legs.add("smb-signing-not-required")
            findings.append(_finding(
                "smb-signing", "high", host,
                "SMB signing not required",
                "NTLM relay target surface: a relayed session "
                "is not bound by message signing"))
        smb1 = _bool(smb.get("smb1_enabled"))
        mark("smb1", host, smb1 is not None)
        if smb1:
            findings.append(_finding(
                "smb1", "medium", host, "SMB1 enabled",
                "legacy dialect with known wormable history; "
                "no signing or encryption guarantees"))

        ldap_signing = _bool(ldap.get("signing_required"))
        mark("ldap-signing", host, ldap_signing is not None)
        if ldap_signing is False:
            legs.add("ldap-signing-not-required")
            findings.append(_finding(
                "ldap-signing", "high", host,
                "LDAP signing not required",
                "NTLM relay to LDAP surface: directory writes "
                "ride a relayed session"))
        binding = ldap.get("channel_binding")
        mark("ldap-channel-binding", host,
             binding in ("never", "when_supported", "always"))
        if binding == "never":
            legs.add("ldap-channel-binding-never")
            findings.append(_finding(
                "ldap-channel-binding", "high", host,
                "LDAP channel binding: never",
                "relay to LDAPS is not bound to the TLS "
                "channel; EPA does not stop it"))
        elif binding == "when_supported":
            findings.append(_finding(
                "ldap-channel-binding", "low", host,
                "LDAP channel binding: when_supported",
                "clients that omit channel binding tokens "
                "stay relayable; always is the hard setting"))
        anon = _bool(ldap.get("anonymous_bind"))
        mark("ldap-anonymous-bind", host, anon is not None)
        if anon:
            findings.append(_finding(
                "ldap-anonymous-bind", "medium", host,
                "anonymous LDAP bind allowed",
                "unauthenticated directory enumeration of "
                "users, groups, and service accounts"))

        accounts = kerb.get("accounts")
        mark("kerberos-preauth", host, accounts is not None)
        for acct in accounts or []:
            if acct.get("preauth_required") is False:
                band = "high" if acct.get("privileged") else \
                    "medium"
                findings.append(_finding(
                    "kerberos-preauth", band, host,
                    "account %s: Kerberos pre-authentication "
                    "not required" % acct.get("name", "?"),
                    "AS-REP roasting surface: anyone can "
                    "request material crackable offline; "
                    "detection only, nothing requested here"))
            types = [str(t).lower() for t in
                     acct.get("encryption_types") or []]
            if types and not any(t.startswith("aes")
                                 for t in types):
                band = "high" if acct.get("spn") else "medium"
                findings.append(_finding(
                    "kerberos-encryption", band, host,
                    "account %s: encryption types %s, no AES"
                    % (acct.get("name", "?"), ",".join(types)),
                    "weak Kerberos encryption only; service "
                    "tickets crack far faster offline"))
        rc4 = _bool(kerb.get("rc4_enabled"))
        mark("kerberos-encryption", host,
             rc4 is not None or bool(accounts))
        if rc4:
            findings.append(_finding(
                "kerberos-encryption", "medium", host,
                "RC4 Kerberos encryption enabled domain-wide",
                "downgrade surface: tickets can be issued "
                "with crackable RC4 instead of AES"))

        v1 = _bool(ntlm.get("ntlmv1_enabled"))
        mark("ntlm-version", host, v1 is not None)
        if v1:
            findings.append(_finding(
                "ntlm-version", "high", host,
                "NTLMv1 enabled",
                "challenge-response is trivially crackable "
                "and relayable; NTLMv2-only is the floor"))
        epa = _bool(ntlm.get("epa_required"))
        mark("epa", host, epa is not None)
        if epa is False:
            legs.add("epa-not-required")
            findings.append(_finding(
                "epa", "medium", host,
                "Extended Protection for Authentication "
                "not required",
                "NTLM relay to HTTP services is not bound "
                "to the TLS channel"))

        llmnr = _bool(naming.get("llmnr_enabled"))
        nbtns = _bool(naming.get("nbtns_enabled"))
        mark("name-resolution-fallback", host,
             llmnr is not None or nbtns is not None)
        if llmnr or nbtns:
            legs.add("name-resolution-fallback")
            on = [n for n, v in (("LLMNR", llmnr),
                                 ("NBT-NS", nbtns)) if v]
            findings.append(_finding(
                "name-resolution-fallback", "medium", host,
                "%s enabled" % " and ".join(on),
                "broadcast name-resolution poisoning "
                "surface feeding credential capture and "
                "relay; detection only, nothing poisoned"))

        unconstrained = deleg.get("unconstrained")
        any_service = deleg.get("constrained_to_any")
        mark("delegation", host,
             unconstrained is not None or any_service is not None)
        for name in unconstrained or []:
            findings.append(_finding(
                "delegation", "high", host,
                "%s: unconstrained delegation" % name,
                "any user authenticating to this host "
                "leaves a reusable TGT behind"))
        for name in any_service or []:
            findings.append(_finding(
                "delegation", "high", host,
                "%s: constrained delegation to any service"
                % name,
                "protocol transition plus any-service "
                "scope impersonates users broadly"))

    # Relay chain: capture leg + target leg on the same host
    # set is a chain candidate, labelled possible, not proven.
    capture = any("name-resolution-fallback" in legs
                  for legs in relay_legs.values())
    targets = {h: sorted(legs & {"smb-signing-not-required",
                                  "ldap-signing-not-required",
                                  "ldap-channel-binding-never",
                                  "epa-not-required"})
               for h, legs in relay_legs.items()}
    targets = {h: t for h, t in targets.items() if t}
    if hosts:
        run.add("relay-chain")
    else:
        not_run.append({"check": "relay-chain", "host": None,
                        "reason": "no hosts observed"})
    chain = None
    if capture and targets:
        chain = {"level": "possible",
                 "capture_leg": "name-resolution fallback",
                 "target_legs": targets,
                 "note": "chain shape only; no poisoning or "
                         "relay was performed"}

    findings.sort(key=lambda f: -SEVERITY[f["band"]])
    if not hosts:
        verdict = "incomplete"
    elif chain:
        verdict = "relay-surface"
    elif findings:
        verdict = "hardening-gaps"
    elif not_run:
        verdict = "incomplete"
    else:
        verdict = "no-gaps-seen"
    return {"verdict": verdict, "findings": findings,
            "relay_chain": chain,
            "denominator": {"checks_total": len(CHECKS),
                            "checks_run": sorted(run),
                            "not_run": not_run},
            "boundary": "detection only: no relay, ticket "
                        "forging, roasting, poisoning, or "
                        "NTDS extraction"}


TEXT_PATTERNS = [
    ("smb-signing", "high",
     r"smb signing (?:is )?(?:disabled|not required)|"
     r"message_signing:\s*disabled",
     "SMB signing disabled in recon text"),
    ("smb1", "medium", r"smb1 (?:is )?enabled|smbv1",
     "SMB1 mentioned as enabled"),
    ("ldap-signing", "high",
     r"ldap signing (?:is )?(?:disabled|not required|none)",
     "LDAP signing not required in recon text"),
    ("ldap-channel-binding", "high",
     r"channel binding[:\s]+never|"
     r"ldap channel binding (?:is )?disabled",
     "LDAP channel binding never/disabled"),
    ("ldap-anonymous-bind", "medium",
     r"anonymous (?:ldap )?bind (?:allowed|succeeded|enabled)",
     "anonymous LDAP bind allowed"),
    ("kerberos-preauth", "medium",
     r"pre-?auth(?:entication)? (?:is )?not required|"
     r"dont_?req_?preauth|as-?rep roastable",
     "Kerberos pre-authentication not required"),
    ("ntlm-version", "high", r"ntlmv1 (?:is )?enabled",
     "NTLMv1 enabled"),
    ("name-resolution-fallback", "medium",
     r"llmnr (?:is )?enabled|nbt-?ns (?:is )?enabled",
     "broadcast name-resolution fallback enabled"),
    ("delegation", "high", r"unconstrained delegation",
     "unconstrained delegation mentioned"),
]


def scan_text(text):
    """Flag hardening signals in recon text already in hand."""
    text = text or ""
    findings = []
    for check, band, pattern, evidence in TEXT_PATTERNS:
        for match in re.finditer(pattern, text, re.I):
            line = text[:match.start()].count("\n") + 1
            findings.append(_finding(
                check, band, "recon-text",
                "%s (line %d)" % (evidence, line),
                "configuration signal in supplied text; "
                "confirm on the in-scope host"))
    seen = {f["check"] for f in findings}
    return {"verdict": "hardening-gaps" if findings
            else "none-seen",
            "findings": findings,
            "denominator": {
                "checks_total": len(CHECKS),
                "checks_run": sorted(seen),
                "not_run": [{"check": c, "host": None,
                             "reason": "no signal in text; "
                                       "absence in text is "
                                       "not absence on host"}
                            for c in CHECKS if c not in seen]},
            "boundary": "detection only; text supplied by "
                        "the hunter, nothing probed"}


def auto_pipeline(bundle=None):
    """spec audit -> text scan -> verdict, with denominator."""
    bundle = bundle or {}
    stages, not_run = {}, []
    if bundle.get("spec"):
        stages["audit"] = audit_spec(bundle["spec"])
    else:
        not_run.append({"stage": "audit",
                        "reason": "no spec supplied"})
    if bundle.get("text"):
        stages["scan"] = scan_text(bundle["text"])
    else:
        not_run.append({"stage": "scan",
                        "reason": "no recon text supplied"})
    findings = []
    for stage in stages.values():
        findings.extend(stage["findings"])
    if not stages:
        verdict = "incomplete"
    elif any(s.get("relay_chain") for s in stages.values()):
        verdict = "relay-surface"
    elif findings:
        verdict = "hardening-gaps"
    elif not_run:
        verdict = "incomplete"
    else:
        verdict = "no-gaps-seen"
    return {"verdict": verdict, "stages": stages,
            "findings": findings,
            "denominator": {"stages_run": sorted(stages),
                            "not_run": not_run}}


def _self_test():
    weak = audit_spec({"hosts": [{
        "host": "dc1",
        "smb": {"signing_required": False,
                "smb1_enabled": True},
        "ldap": {"signing_required": False,
                 "channel_binding": "never",
                 "anonymous_bind": True},
        "kerberos": {"rc4_enabled": True, "accounts": [
            {"name": "svc-sql", "preauth_required": False,
             "spn": True, "privileged": True,
             "encryption_types": ["rc4"]}]},
        "ntlm": {"ntlmv1_enabled": True,
                 "epa_required": False},
        "name_resolution": {"llmnr_enabled": True,
                            "nbtns_enabled": False},
        "delegation": {"unconstrained": ["app01"],
                       "constrained_to_any": []}}]})
    assert weak["verdict"] == "relay-surface", weak
    assert weak["relay_chain"]["level"] == "possible"
    hard = audit_spec({"hosts": [{
        "host": "dc1",
        "smb": {"signing_required": True,
                "smb1_enabled": False},
        "ldap": {"signing_required": True,
                 "channel_binding": "always",
                 "anonymous_bind": False},
        "kerberos": {"rc4_enabled": False, "accounts": [
            {"name": "svc-sql", "preauth_required": True,
             "spn": True, "privileged": False,
             "encryption_types": ["aes256"]}]},
        "ntlm": {"ntlmv1_enabled": False,
                 "epa_required": True},
        "name_resolution": {"llmnr_enabled": False,
                            "nbtns_enabled": False},
        "delegation": {"unconstrained": [],
                       "constrained_to_any": []}}]})
    assert hard["verdict"] == "no-gaps-seen", hard
    assert audit_spec({})["verdict"] == "incomplete"
    print("self-test PASS: relay-surface, no-gaps-seen, "
          "incomplete")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("audit", "scan", "auto"):
        p = sub.add_parser(name)
        p.add_argument("path")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return _self_test()
    with open(args.path, encoding="utf-8") as fh:
        raw = fh.read()
    if args.cmd == "scan":
        result = scan_text(raw)
    elif args.cmd == "audit":
        result = audit_spec(json.loads(raw))
    else:
        result = auto_pipeline(json.loads(raw))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
