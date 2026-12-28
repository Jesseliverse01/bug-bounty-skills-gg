#!/usr/bin/env python3
"""CVE intelligence lane: known-vuln verdicts before deep hunting.

Why this exists. Paid CVE-intelligence platforms aggregate public
feeds and sell the aggregation. The feeds themselves are free and
keyless: CISA KEV, FIRST EPSS, OSV, and endoflife.date. This
module is that aggregation, own-written, wired into the hunt
instead of a subscription. A known CVE on a fingerprinted version
is usually a duplicate, not a finding, so the value here is
prioritisation: which targets run unpatched or end-of-life
versions, which known issues to expect before burning hours, and
a known-issue signal the dupe check can consume.

Patterns adapted own-written, no code or text copied:
  - urgency scoring in the shape of kijultzy/exploitpulse (MIT):
    EPSS velocity, a pre-KEV radar for high-EPSS CVEs not yet in
    KEV, and transparent arithmetic instead of a black-box score
  - exposure-aware ranking in the shape of offseq/threat-finder
    (Apache-2.0): what matters is the service actually exposed,
    public versus authenticated versus loopback, and ecosystem
    version rules so distro backports do not false-flag
  - version matching in the shape of patchorder (MIT): inventory
    resolved to a product identity with a confidence, a local
    matcher deciding affected from the official range, KEV due
    dates carried into the verdict
  - end-of-life data from endoflife-date/endoflife.date (MIT),
    public API, no key

Pointers only, never folded in: anchore/grype plus syft
(Apache-2.0) for SBOM scanning, their database is theirs to
maintain; vulnerability-lookup/vulnerability-lookup (AGPL-3.0)
for cross-source correlation, query the public CIRCL instance
by hand if needed. AGPL code never enters this MIT repo.

Honesty rules, same as the rest of the machine: offline is the
default, fetching is opt-in, a failed or skipped source is
labelled NOT RUN in the denominator, and a clean verdict only
covers the checks that actually ran. Nothing here touches a
target; it reads public feeds and a local inventory.

Usage:
  cve_intel.py lookup CVE-2024-0000 [--fetch]
  cve_intel.py audit inventory.json [--fetch]
  cve_intel.py eol <product> [--version X] [--fetch]
  cve_intel.py match <version> '<range>'   # e.g. '>=1.0,<2.0'
  cve_intel.py refresh [--watch watch.json] [--interval-hours 6]
  cve_intel.py auto inventory.json [--fetch]  # full pipeline
  cve_intel.py self-test                   # lab fixtures only

Inventory shape: a list, or {"inventory": [...]}, of
  {"product": "nginx", "version": "1.24.0",
   "ecosystem": "deb", "exposure": "public",
   "cves": [ {record}, ... ], "eol": {cycle record}}
Records may be supplied inline (offline, deterministic) or
fetched with --fetch. Exit 0 ok, 1 self-test failure, 2 bad input.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chain_plan  # noqa: E402

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
EOL_URL = "https://endoflife.date/api/"
USER_AGENT = "vulnexgg cve_intel"
DEFAULT_TTL = 6 * 3600

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
# Distro packaging markers: a version carrying one of these may
# already contain a backported fix, so an upstream range match
# is a lead to verify against the distro changelog, not a verdict.
BACKPORT_MARKERS = ("+deb", "ubuntu", ".el", "+bpo", "~bpo",
                    "-security", "+dfsg", ".fc")
EXPOSURE_WEIGHT = {"public": 1.0, "authenticated": 0.7,
                   "internal": 0.45, "loopback": 0.2,
                   "unknown": 0.6}


# ------------------------------------------------------------ cache
def cache_dir():
    base = os.environ.get("VULNEXGG_CACHE")
    if base:
        return Path(base) / "cve_intel"
    return Path.home() / ".cache" / "vulnexgg" / "cve_intel"


def _cache_path(name):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    return cache_dir() / f"{safe}.json"


def cache_read(name, ttl=DEFAULT_TTL, now=None):
    """Return (payload, age_seconds, fresh) or None."""
    path = _cache_path(name)
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
        age = (time.time() if now is None else now) \
            - float(blob["fetched_at"])
        return blob["payload"], age, age <= ttl
    except (OSError, ValueError, KeyError, TypeError):
        return None


def cache_write(name, payload, now=None):
    path = _cache_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(
        {"fetched_at": time.time() if now is None else now,
         "payload": payload}),
        encoding="utf-8")
    tmp.replace(path)
    return path


def _http_json(url, opener=None, data=None):
    if opener is not None:
        return opener(url, data)
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        url, data=body,
        headers={"User-Agent": USER_AGENT,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_cached(name, url, opener=None, data=None,
                 ttl=DEFAULT_TTL, now=None):
    """Fetch with cache. Fresh cache wins; a failed fetch falls
    back to stale cache labelled stale; no cache and no fetch is
    a hard error so callers label the source NOT RUN instead of
    reading silence as clean."""
    hit = cache_read(name, ttl=ttl, now=now)
    if hit and hit[2]:
        return {"payload": hit[0], "source": "cache",
                "age_seconds": round(hit[1])}
    try:
        payload = _http_json(url, opener=opener, data=data)
    except Exception as exc:
        if hit:
            return {"payload": hit[0], "source": "stale-cache",
                    "age_seconds": round(hit[1]),
                    "fetch_error": str(exc)}
        raise ValueError(f"fetch failed for {name}: {exc}") from exc
    cache_write(name, payload, now=now)
    return {"payload": payload, "source": "live",
            "age_seconds": 0}


# ---------------------------------------------------------- fetchers
def fetch_kev(opener=None, ttl=DEFAULT_TTL, now=None):
    """CISA KEV catalog indexed by CVE id."""
    got = fetch_cached("kev", KEV_URL, opener=opener, ttl=ttl,
                       now=now)
    index = {}
    for row in got["payload"].get("vulnerabilities", []):
        cve = (row.get("cveID") or "").upper()
        if cve:
            index[cve] = {
                "kev": True,
                "date_added": row.get("dateAdded"),
                "due_date": row.get("dueDate"),
                "ransomware": row.get(
                    "knownRansomwareCampaignUse", "Unknown"),
                "vendor": row.get("vendorProject"),
                "product": row.get("product"),
                "required_action": row.get("requiredAction"),
            }
    return {"index": index, "source": got["source"],
            "age_seconds": got["age_seconds"]}


def fetch_epss(cve_ids, opener=None, ttl=DEFAULT_TTL, now=None):
    """FIRST EPSS scores for a batch of CVE ids, no key."""
    ids = [c.upper() for c in cve_ids if CVE_RE.match(c or "")]
    if not ids:
        return {"index": {}, "source": "no-ids", "age_seconds": 0}
    name = "epss-" + "-".join(sorted(ids))[:120]
    url = EPSS_URL + "?cve=" + ",".join(sorted(ids))
    got = fetch_cached(name, url, opener=opener, ttl=ttl, now=now)
    index = {}
    for row in got["payload"].get("data", []):
        try:
            index[row["cve"].upper()] = {
                "epss": float(row["epss"]),
                "percentile": float(row["percentile"]),
                "date": row.get("date"),
            }
        except (KeyError, TypeError, ValueError):
            continue
    return {"index": index, "source": got["source"],
            "age_seconds": got["age_seconds"]}


def fetch_osv_package(ecosystem, package, version=None,
                      opener=None, ttl=DEFAULT_TTL, now=None):
    """OSV query for one package, optionally at one version."""
    query = {"package": {"ecosystem": ecosystem, "name": package}}
    if version:
        query["version"] = version
    name = f"osv-{ecosystem}-{package}-{version or 'any'}"
    got = fetch_cached(name, OSV_QUERY_URL, opener=opener,
                       data=query, ttl=ttl, now=now)
    return {"vulns": got["payload"].get("vulns", []),
            "source": got["source"],
            "age_seconds": got["age_seconds"]}


def fetch_eol(product, opener=None, ttl=DEFAULT_TTL, now=None):
    """endoflife.date cycles for one product, no key."""
    slug = re.sub(r"[^a-z0-9-]", "-", product.lower()).strip("-")
    got = fetch_cached(f"eol-{slug}", EOL_URL + slug + ".json",
                       opener=opener, ttl=ttl, now=now)
    return {"cycles": got["payload"], "source": got["source"],
            "age_seconds": got["age_seconds"]}


# --------------------------------------------------- version matcher
def parse_version(version):
    """Split a version into comparable numeric and text parts.
    Epochs, distro suffixes, and prerelease tags are separated so
    1:2.0-1ubuntu3 compares as core 2.0 with packaging noted."""
    raw = str(version or "").strip().lower()
    backport = any(m in raw for m in BACKPORT_MARKERS)
    core = raw.split(":", 1)[-1]          # drop epoch
    core = core.split("+", 1)[0]          # drop build metadata
    core = re.split(r"[-~]", core, 1)[0]  # drop packaging suffix
    parts = []
    for chunk in core.split("."):
        digits = re.match(r"\d+", chunk)
        parts.append(int(digits.group()) if digits else 0)
    return {"raw": str(version), "core": parts or [0],
            "backport_marker": backport}


def compare_versions(a, b):
    pa, pb = parse_version(a)["core"], parse_version(b)["core"]
    width = max(len(pa), len(pb))
    pa += [0] * (width - len(pa))
    pb += [0] * (width - len(pb))
    return (pa > pb) - (pa < pb)


_OPS = {
    "<": lambda c: c < 0, "<=": lambda c: c <= 0,
    ">": lambda c: c > 0, ">=": lambda c: c >= 0,
    "==": lambda c: c == 0, "=": lambda c: c == 0,
    "!=": lambda c: c != 0,
}


def version_in_range(version, range_text):
    """Patchorder-shaped local matcher: comma-AND comparators,
    bare version means equality, empty range matches nothing
    rather than everything."""
    text = str(range_text or "").strip()
    if not text:
        return {"affected": False, "reason": "empty range",
                "confidence": "none"}
    for clause in text.split(","):
        clause = clause.strip()
        match = re.match(r"^(<=|>=|==|!=|<|>|=)?\s*(.+)$", clause)
        op = match.group(1) or "=="
        bound = match.group(2).strip()
        if not _OPS[op](compare_versions(version, bound)):
            return {"affected": False,
                    "reason": f"{version} fails {clause}",
                    "confidence": "high"}
    parsed = parse_version(version)
    confidence = "medium" if parsed["backport_marker"] else "high"
    reason = f"{version} inside {text}"
    if parsed["backport_marker"]:
        reason += ("; distro packaging marker present, verify "
                   "backport in the distro changelog before "
                   "claiming affected")
    return {"affected": True, "reason": reason,
            "confidence": confidence}


def osv_affected(version, osv_record):
    """Decide affected from an OSV record's ranges and explicit
    version list. Events are introduced/fixed/last_affected."""
    for affected in osv_record.get("affected", []):
        if version in (affected.get("versions") or []):
            return {"affected": True,
                    "reason": f"{version} listed explicitly",
                    "confidence": "high"}
        for rng in affected.get("ranges", []):
            introduced, fixed, last = None, None, None
            for event in rng.get("events", []):
                introduced = event.get("introduced", introduced)
                fixed = event.get("fixed", fixed)
                last = event.get("last_affected", last)
            clauses = []
            if introduced and introduced != "0":
                clauses.append(f">={introduced}")
            if fixed:
                clauses.append(f"<{fixed}")
            if last:
                clauses.append(f"<={last}")
            if clauses:
                verdict = version_in_range(
                    version, ",".join(clauses))
                if verdict["affected"]:
                    return verdict
    return {"affected": False,
            "reason": f"{version} outside every OSV range",
            "confidence": "high"}


def resolve_identity(entry):
    """Inventory entry to product identity with confidence, the
    patchorder step: a CPE or ecosystem+package resolves high,
    a bare product name medium, neither low."""
    if entry.get("cpe"):
        return {"identity": entry["cpe"], "confidence": "high",
                "basis": "cpe supplied"}
    if entry.get("ecosystem") and entry.get("package"):
        return {"identity": f"{entry['ecosystem']}/"
                            f"{entry['package']}",
                "confidence": "high", "basis": "ecosystem package"}
    if entry.get("product"):
        return {"identity": entry["product"],
                "confidence": "medium", "basis": "product name"}
    return {"identity": None, "confidence": "low",
            "basis": "no product identity supplied"}


# --------------------------------------------------------- EOL check
def eol_status(product, version, cycles, today=None):
    """Match a version to its release cycle and say whether that
    cycle is end-of-life. Unknown cycle is NOT RUN, never clean."""
    today = today or date.today()
    core = parse_version(version)["core"]
    best = None
    for cycle in cycles or []:
        name = str(cycle.get("cycle", ""))
        cparts = parse_version(name)["core"]
        if core[:len(cparts)] == cparts:
            if best is None or len(cparts) > len(
                    parse_version(best["cycle"])["core"]):
                best = cycle
    if best is None:
        return {"product": product, "version": version,
                "status": "not_run",
                "reason": "no matching release cycle in EOL data"}
    eol = best.get("eol")
    if eol is True:
        status, reason = "eol", "cycle marked end-of-life"
    elif isinstance(eol, str):
        try:
            eol_date = date.fromisoformat(eol)
        except ValueError:
            return {"product": product, "version": version,
                    "status": "not_run",
                    "reason": f"unparseable eol date {eol!r}"}
        status = "eol" if today >= eol_date else "supported"
        reason = f"cycle {best.get('cycle')} eol {eol}"
    elif eol is False:
        status, reason = "supported", "cycle still supported"
    else:
        return {"product": product, "version": version,
                "status": "not_run",
                "reason": "cycle carries no eol field"}
    return {"product": product, "version": version,
            "cycle": best.get("cycle"), "status": status,
            "reason": reason,
            "latest": best.get("latest")}


# --------------------------------------------------- urgency scoring
def urgency(record, today=None):
    """Transparent urgency arithmetic, exploitpulse-shaped.

    record fields, all optional except an id: kev (bool or KEV
    row), epss, epss_percentile, epss_velocity_7d (score delta
    over 7 days when the caller tracked it), cvss_vector or
    cvss_base, exposure, eol (bool), published (ISO date).
    Every point is itemised; missing inputs score zero and are
    named, so a low score from missing data reads differently
    from a low score from calm data."""
    today = today or date.today()
    points, missing = {}, []
    kev = record.get("kev")
    if isinstance(kev, dict):
        kev_row, kev = kev, True
    else:
        kev_row = {}
    if kev:
        points["kev_listed"] = 30
        if str(kev_row.get("ransomware", "")).lower() == "known":
            points["kev_ransomware"] = 10
        due = kev_row.get("due_date")
        if due:
            try:
                if today > date.fromisoformat(str(due)):
                    points["kev_due_overdue"] = 10
            except ValueError:
                missing.append("kev_due_date_unparseable")
    epss = record.get("epss")
    if isinstance(epss, (int, float)):
        points["epss"] = round(25 * float(epss), 1)
        velocity = record.get("epss_velocity_7d")
        if isinstance(velocity, (int, float)) and velocity > 0:
            points["epss_velocity_7d"] = round(
                min(10.0, 100 * float(velocity)), 1)
    else:
        missing.append("epss")
    base = record.get("cvss_base")
    if base is None and record.get("cvss_vector"):
        try:
            base = chain_plan.cvss31(
                record["cvss_vector"])["base_score"]
        except (ValueError, KeyError):
            missing.append("cvss_vector_unparseable")
    if isinstance(base, (int, float)):
        points["cvss"] = round(2 * float(base), 1)
    else:
        missing.append("cvss")
    exposure = str(record.get("exposure", "unknown")).lower()
    weight = EXPOSURE_WEIGHT.get(exposure, EXPOSURE_WEIGHT["unknown"])
    points["exposure"] = round(10 * weight, 1)
    if record.get("eol"):
        points["end_of_life"] = 10
    score = round(min(100.0, sum(points.values())), 1)
    band = ("critical" if score >= 75 else "high" if score >= 55
            else "medium" if score >= 35 else "low" if score >= 15
            else "watch")
    pre_kev = bool(not kev and isinstance(epss, (int, float))
                   and epss >= 0.5)
    return {"cve_id": record.get("cve_id") or record.get("id"),
            "score": score, "band": band, "points": points,
            "missing_inputs": missing,
            "pre_kev_radar": pre_kev,
            "exposure": exposure,
            "note": "planning priority from public signals, not "
                    "a severity claim; severity language belongs "
                    "to the program"}


# ------------------------------------------------------------ lookup
def lookup(cve_id, fetch=False, opener=None, today=None,
           kev_index=None, epss_index=None):
    """One CVE, enriched: KEV, EPSS, urgency, dupe signal.
    Offline by default; supplied indexes count as run checks,
    unfetched sources are NOT RUN."""
    cve_id = str(cve_id or "").upper()
    if not CVE_RE.match(cve_id):
        raise ValueError(f"not a CVE id: {cve_id!r}")
    run, not_run = [], []
    record = {"cve_id": cve_id}
    if kev_index is None and fetch:
        try:
            kev_index = fetch_kev(opener=opener)["index"]
        except ValueError:
            not_run.append("kev_fetch_failed")
    if kev_index is not None:
        run.append("kev")
        record["kev"] = kev_index.get(cve_id, False)
    elif "kev_fetch_failed" not in not_run:
        not_run.append("kev_not_fetched")
    if epss_index is None and fetch:
        try:
            epss_index = fetch_epss([cve_id], opener=opener)["index"]
        except ValueError:
            not_run.append("epss_fetch_failed")
    if epss_index is not None:
        run.append("epss")
        row = epss_index.get(cve_id) or {}
        record["epss"] = row.get("epss")
        record["epss_percentile"] = row.get("percentile")
    elif "epss_fetch_failed" not in not_run:
        not_run.append("epss_not_fetched")
    record["urgency"] = urgency(record, today=today)
    record["known_issue_signal"] = known_issue_signal(record)
    record["checks_run"] = run
    record["checks_not_run"] = not_run
    return record


def known_issue_signal(record):
    """The dupe-check hand-off: a known CVE is a known issue, so
    a finding that is just this CVE on this version should expect
    duplicate or informative. The signal carries the query text
    dupe_predict consumes and the honest expectation."""
    cve_id = record.get("cve_id") or record.get("id") or "CVE"
    kev = bool(record.get("kev"))
    return {
        "cve_id": cve_id,
        "known_issue": True,
        "kev_listed": kev,
        "expectation": ("known exploited and publicly catalogued; "
                        "reporting the CVE itself expects "
                        "duplicate or informative, hunt the "
                        "chain or the variant instead"
                        if kev else
                        "publicly catalogued CVE; reporting it "
                        "as-is expects duplicate or informative "
                        "unless the program pays for known-vuln "
                        "exposure"),
        "dupe_query": f"{cve_id} known vulnerability "
                      f"{record.get('product', '')} "
                      f"{record.get('summary', '')}".strip(),
    }


def dupe_check_known(record, top=5):
    """Run the known-issue signal through dupe_predict when the
    caller wants neighbours attached. Lazy import: the index is
    heavy and most audits only need the signal."""
    signal = known_issue_signal(record)
    try:
        import dupe_predict
        neighbours = dupe_predict.predict(signal["dupe_query"],
                                          top=top)
    except Exception as exc:  # index absent is NOT RUN, not clean
        return {**signal, "dupe_neighbours": None,
                "dupe_status": f"not_run: {exc}"}
    return {**signal, "dupe_neighbours": neighbours,
            "dupe_status": "run"}


# ------------------------------------------------------------- audit
def _record_from_osv(vuln):
    aliases = vuln.get("aliases") or []
    cve_id = next((a for a in aliases if CVE_RE.match(a)),
                  vuln.get("id"))
    severity = vuln.get("severity") or []
    vector = next((s.get("score") for s in severity
                   if "CVSS" in str(s.get("type", ""))), None)
    return {"cve_id": cve_id, "osv_id": vuln.get("id"),
            "summary": vuln.get("summary", ""),
            "cvss_vector": vector, "osv": vuln}


def audit_inventory(inventory, fetch=False, opener=None,
                    today=None):
    """Audit a fingerprinted inventory: identity, version match,
    EOL, urgency, exposure ranking, one verdict with denominator.

    Inline records (entry cves / eol cycles) run offline. With
    fetch=True, OSV, KEV, EPSS, and EOL are pulled keyless and
    cached; a source that fails is NOT RUN, never clean."""
    today = today or date.today()
    entries = inventory.get("inventory", inventory) \
        if isinstance(inventory, dict) else inventory
    if not isinstance(entries, list):
        raise ValueError("inventory must be a list or "
                         "{inventory: [...]}")
    kev_index = epss_index = None
    source_status = {}
    if fetch:
        try:
            got = fetch_kev(opener=opener)
            kev_index, source_status["kev"] = got["index"], got["source"]
        except ValueError as exc:
            source_status["kev"] = f"not_run: {exc}"
    findings, rows = [], []
    checks_run, checks_not_run = set(), set()
    for entry in entries:
        identity = resolve_identity(entry)
        product = entry.get("product") or entry.get("package") or "?"
        version = str(entry.get("version") or "")
        exposure = str(entry.get("exposure", "unknown")).lower()
        row = {"product": product, "version": version,
               "identity": identity, "exposure": exposure,
               "findings": []}
        # EOL lane
        cycles = entry.get("eol_cycles") or entry.get("eol")
        if cycles is None and fetch and entry.get("product"):
            try:
                got = fetch_eol(entry["product"], opener=opener)
                cycles = got["cycles"]
                source_status[f"eol:{product}"] = got["source"]
            except ValueError as exc:
                source_status[f"eol:{product}"] = f"not_run: {exc}"
        if cycles:
            checks_run.add("eol")
            row["eol"] = eol_status(product, version, cycles,
                                    today=today)
            if row["eol"]["status"] == "not_run":
                checks_not_run.add(f"eol:{product}")
        else:
            row["eol"] = {"status": "not_run",
                          "reason": "no EOL data supplied or fetched"}
            checks_not_run.add(f"eol:{product}")
        is_eol = row["eol"].get("status") == "eol"
        # CVE records: inline, or OSV by ecosystem package
        records = list(entry.get("cves") or [])
        if fetch and entry.get("ecosystem") and entry.get("package"):
            try:
                got = fetch_osv_package(
                    entry["ecosystem"], entry["package"],
                    version or None, opener=opener)
                records += [_record_from_osv(v)
                            for v in got["vulns"]]
                source_status[f"osv:{product}"] = got["source"]
                checks_run.add("osv")
            except ValueError as exc:
                source_status[f"osv:{product}"] = f"not_run: {exc}"
                checks_not_run.add(f"osv:{product}")
        if records:
            checks_run.add("cve_match")
        else:
            checks_not_run.add(f"cve_match:{product}")
        if fetch and records and epss_index is None:
            ids = [r.get("cve_id") for r in records
                   if r.get("cve_id")]
            try:
                got = fetch_epss(ids, opener=opener)
                epss_index = got["index"]
                source_status["epss"] = got["source"]
            except ValueError as exc:
                source_status["epss"] = f"not_run: {exc}"
        for record in records:
            match = None
            if record.get("osv"):
                match = osv_affected(version, record["osv"])
            elif record.get("affected_range"):
                match = version_in_range(
                    version, record["affected_range"])
            elif record.get("affected_versions"):
                match = {"affected": version in
                         record["affected_versions"],
                         "reason": "explicit version list",
                         "confidence": "high"}
            if match is None:
                checks_not_run.add(
                    f"match:{record.get('cve_id', product)}")
                continue
            if not match["affected"]:
                continue
            enriched = dict(record)
            enriched.pop("osv", None)
            cve_id = (enriched.get("cve_id") or "").upper()
            if kev_index is not None:
                checks_run.add("kev")
                enriched["kev"] = kev_index.get(cve_id, False)
            if epss_index is not None:
                checks_run.add("epss")
                erow = epss_index.get(cve_id) or {}
                enriched.setdefault("epss", erow.get("epss"))
            enriched["exposure"] = exposure
            enriched["eol"] = is_eol
            enriched["product"] = product
            finding = {
                "product": product, "version": version,
                "cve_id": enriched.get("cve_id"),
                "match": match,
                "identity_confidence": identity["confidence"],
                "urgency": urgency(enriched, today=today),
                "known_issue_signal": known_issue_signal(enriched),
                "chain_plan": chain_plan.cve_enrich({
                    "id": enriched.get("cve_id"),
                    "description": enriched.get("summary", ""),
                    "cvss_vector": enriched.get("cvss_vector"),
                    "kev": bool(enriched.get("kev")),
                    "epss": enriched.get("epss")}),
            }
            row["findings"].append(finding)
            findings.append(finding)
        rows.append(row)
    # Exposure-aware ranking: urgency already carries exposure,
    # public surface wins ties, loopback sinks but never vanishes.
    findings.sort(key=lambda f: (
        -f["urgency"]["score"],
        -EXPOSURE_WEIGHT.get(f["urgency"]["exposure"], 0.6)))
    eol_rows = [r for r in rows
                if r["eol"].get("status") == "eol"]
    if findings:
        verdict = "known-vulnerable"
    elif eol_rows:
        verdict = "end-of-life"
    elif checks_not_run:
        verdict = "incomplete"
    else:
        verdict = "no-known-issue-found"
    return {
        "verdict": verdict,
        "findings": findings,
        "inventory": rows,
        "checks_run": sorted(checks_run),
        "checks_not_run": sorted(checks_not_run),
        "denominator": f"{len(checks_run)} source lanes run, "
                       f"{len(checks_not_run)} not run",
        "source_status": source_status,
        "note": "known CVEs expect duplicate or informative as "
                "findings; the value is target prioritisation, "
                "EOL and unpatched detection, and hunting the "
                "chain or variant instead",
    }


# -------------------------------------------------------- automation
# The lane runs itself: feeds refresh on a schedule into the
# cache, an inventory goes through fixed workflow stages with
# gates between them, and the verdict comes out the other end
# without a human stitching calls together. Hunt init and the
# daemon call into this; MCP exposes it.
WORKFLOW_STAGES = ["fingerprint", "match", "urgency", "exposure",
                   "dupe-signal", "verdict"]


def refresh_feeds(watch=None, opener=None, interval_hours=6,
                  now=None):
    """Scheduled feed refresh, cron-friendly one-shot.

    watch: {"cves": [...], "products": [...],
            "packages": [{"ecosystem":, "package":, "version":}]}
    KEV always refreshes; EPSS, EOL, and OSV refresh for the
    watched names. Each source reports live, cache, stale-cache,
    or not_run with the error; one dead feed never blocks the
    others. Returns next_refresh_epoch for the scheduler."""
    watch = watch or {}
    now = time.time() if now is None else now
    ttl = max(60, int(interval_hours * 3600))
    sources = {}
    try:
        got = fetch_kev(opener=opener, ttl=ttl, now=now)
        sources["kev"] = {"status": got["source"],
                          "entries": len(got["index"])}
    except ValueError as exc:
        sources["kev"] = {"status": "not_run", "error": str(exc)}
    cves = watch.get("cves") or []
    if cves:
        try:
            got = fetch_epss(cves, opener=opener, ttl=ttl, now=now)
            sources["epss"] = {"status": got["source"],
                               "entries": len(got["index"])}
        except ValueError as exc:
            sources["epss"] = {"status": "not_run",
                               "error": str(exc)}
    for product in watch.get("products") or []:
        try:
            got = fetch_eol(product, opener=opener, ttl=ttl,
                            now=now)
            sources[f"eol:{product}"] = {
                "status": got["source"],
                "entries": len(got["cycles"])}
        except ValueError as exc:
            sources[f"eol:{product}"] = {"status": "not_run",
                                         "error": str(exc)}
    for pkg in watch.get("packages") or []:
        key = f"osv:{pkg.get('ecosystem')}/{pkg.get('package')}"
        try:
            got = fetch_osv_package(pkg["ecosystem"],
                                    pkg["package"],
                                    pkg.get("version"),
                                    opener=opener, ttl=ttl, now=now)
            sources[key] = {"status": got["source"],
                            "entries": len(got["vulns"])}
        except (ValueError, KeyError) as exc:
            sources[key] = {"status": "not_run", "error": str(exc)}
    failed = [k for k, v in sources.items()
              if v["status"] == "not_run"]
    return {"sources": sources,
            "ok": not failed,
            "failed": failed,
            "refreshed_at_epoch": now,
            "interval_hours": interval_hours,
            "next_refresh_epoch": now + ttl,
            "cron_hint": f"0 */{max(1, int(interval_hours))} "
                         "* * * cve_intel.py refresh "
                         "--watch watch.json"}


def refresh_due(last_refresh_epoch, interval_hours=6, now=None):
    now = time.time() if now is None else now
    if not last_refresh_epoch:
        return True
    return now >= last_refresh_epoch + interval_hours * 3600


def auto_pipeline(inventory, fetch=False, opener=None, today=None):
    """Full automation workflow over one inventory.

    Stages run in order, each recorded: fingerprint (identity
    resolution), match (version ranges and EOL), urgency,
    exposure ranking, dupe-signal, verdict. Gates between
    stages: an identity that resolves low-confidence cannot
    produce a high-confidence finding, an incomplete denominator
    cannot produce a clean verdict, and a public critical-band
    known-vuln raises the prioritise flag instead of quietly
    joining the queue."""
    audit = audit_inventory(inventory, fetch=fetch, opener=opener,
                            today=today)
    entries = audit["inventory"]
    stages = []
    stages.append({
        "stage": "fingerprint", "status": "run",
        "detail": f"{len(entries)} inventory entries, identities "
                  + ", ".join(
                      f"{r['product']}:"
                      f"{r['identity']['confidence']}"
                      for r in entries)})
    stages.append({
        "stage": "match", "status": "run",
        "detail": f"{len(audit['findings'])} affected matches, "
                  f"lanes run {audit['checks_run']}, "
                  f"not run {audit['checks_not_run']}"})
    top = audit["findings"][0] if audit["findings"] else None
    stages.append({
        "stage": "urgency", "status": "run",
        "detail": (f"top {top['cve_id']} score "
                   f"{top['urgency']['score']} band "
                   f"{top['urgency']['band']}" if top
                   else "no affected CVE to score")})
    stages.append({
        "stage": "exposure", "status": "run",
        "detail": "ranked public first, loopback last: "
                  + (", ".join(f"{f['product']}/"
                               f"{f['urgency']['exposure']}"
                               for f in audit["findings"])
                     or "no findings")})
    stages.append({
        "stage": "dupe-signal", "status": "run",
        "detail": (f"{len(audit['findings'])} known-issue "
                   "signals ready for dupe check; known CVEs "
                   "expect duplicate or informative"
                   if audit["findings"] else
                   "no known-issue signal to hand off")})
    gates = []
    low_identity = [f for f in audit["findings"]
                    if f["identity_confidence"] == "low"]
    gates.append({
        "gate": "identity-confidence",
        "status": "warn" if low_identity else "pass",
        "detail": (f"{len(low_identity)} findings on "
                   "low-confidence identity; verify product "
                   "before claiming" if low_identity else
                   "every finding identity resolved")})
    gates.append({
        "gate": "honesty-denominator",
        "status": "warn" if audit["checks_not_run"] else "pass",
        "detail": audit["denominator"]
                  + ("; verdict cannot read clean"
                     if audit["checks_not_run"] else "")})
    prioritise = bool(top and top["urgency"]["band"] in
                      ("critical", "high")
                      and top["urgency"]["exposure"] == "public")
    gates.append({
        "gate": "prioritise",
        "status": "raised" if prioritise else "pass",
        "detail": (f"public {top['urgency']['band']} known-vuln "
                   f"{top['cve_id']} on {top['product']}; hunt "
                   "the chain or variant first, the CVE itself "
                   "is a known issue" if prioritise else
                   "no public high-urgency known-vuln")})
    stages.append({"stage": "verdict", "status": "run",
                   "detail": audit["verdict"]})
    return {"verdict": audit["verdict"],
            "prioritise": prioritise,
            "stages": stages,
            "gates": gates,
            "audit": audit,
            "next_action": (
                "prioritise this target; known issue, hunt the "
                "chain or variant" if prioritise else
                "complete the NOT RUN lanes before trusting a "
                "clean read" if audit["verdict"] == "incomplete"
                else "proceed with the hunt plan; known-vuln "
                     "surface is mapped")}


def hunt_summary(inventory, fetch=False, opener=None, today=None):
    """Compact state block hunt init stores: verdict, top
    finding, denominator, prioritise flag. Full audit stays in
    the artifact, not the hunt state."""
    pipe = auto_pipeline(inventory, fetch=fetch, opener=opener,
                         today=today)
    audit = pipe["audit"]
    top = audit["findings"][0] if audit["findings"] else None
    return {"verdict": pipe["verdict"],
            "prioritise": pipe["prioritise"],
            "findings": len(audit["findings"]),
            "top_finding": ({"product": top["product"],
                             "version": top["version"],
                             "cve_id": top["cve_id"],
                             "urgency_score":
                                 top["urgency"]["score"],
                             "urgency_band":
                                 top["urgency"]["band"],
                             "exposure":
                                 top["urgency"]["exposure"]}
                            if top else None),
            "checks_run": audit["checks_run"],
            "checks_not_run": audit["checks_not_run"],
            "next_action": pipe["next_action"]}


# ---------------------------------------------------------- self-test
def _fixture_inventory():
    return {"inventory": [
        {"product": "nginx", "version": "1.24.0",
         "exposure": "public",
         "eol_cycles": [{"cycle": "1.24", "eol": "2025-04-23",
                         "latest": "1.24.0"}],
         "cves": [{"cve_id": "CVE-2024-0001",
                   "summary": "lab fixture request smuggling",
                   "affected_range": ">=1.0,<1.25.0",
                   "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                  "S:U/C:H/I:H/A:H",
                   "kev": {"due_date": "2020-01-01",
                           "ransomware": "Known"},
                   "epss": 0.9, "epss_velocity_7d": 0.2}]},
        {"product": "openssl", "version": "3.0.2-0ubuntu1",
         "exposure": "loopback",
         "cves": [{"cve_id": "CVE-2024-0002",
                   "affected_range": "<3.0.8", "epss": 0.01}]},
        {"product": "redis", "version": "7.2.4",
         "exposure": "internal",
         "eol_cycles": [{"cycle": "7.2", "eol": False}],
         "cves": [{"cve_id": "CVE-2024-0003",
                   "affected_range": "<7.0"}]},
    ]}


def cmd_self_test():
    checks = []
    checks.append(("version compare pads and orders",
                   compare_versions("1.24", "1.24.0") == 0
                   and compare_versions("1.9", "1.10") < 0))
    hit = version_in_range("1.24.0", ">=1.0,<1.25.0")
    miss = version_in_range("1.26.0", ">=1.0,<1.25.0")
    checks.append(("range matcher affected and clean",
                   hit["affected"] and not miss["affected"]))
    backport = version_in_range("3.0.2-0ubuntu1", "<3.0.8")
    checks.append(("backport marker lowers confidence",
                   backport["affected"]
                   and backport["confidence"] == "medium"))
    osv = {"affected": [{"ranges": [{"events": [
        {"introduced": "1.0"}, {"fixed": "1.25.0"}]}]}]}
    checks.append(("osv range decides affected",
                   osv_affected("1.24.0", osv)["affected"]
                   and not osv_affected("1.25.0", osv)["affected"]))
    eol = eol_status("nginx", "1.24.0",
                     [{"cycle": "1.24", "eol": "2025-04-23"}],
                     today=date(2026, 1, 1))
    checks.append(("eol cycle flagged", eol["status"] == "eol"))
    unknown = eol_status("nginx", "9.9", [], today=date(2026, 1, 1))
    checks.append(("unknown cycle is not run",
                   unknown["status"] == "not_run"))
    hot = urgency({"cve_id": "CVE-2024-0001",
                   "kev": {"due_date": "2020-01-01",
                           "ransomware": "Known"},
                   "epss": 0.9, "epss_velocity_7d": 0.2,
                   "cvss_base": 9.8, "exposure": "public",
                   "eol": True}, today=date(2026, 1, 1))
    checks.append(("urgency arithmetic itemised and capped",
                   hot["score"] == 100.0
                   and hot["band"] == "critical"
                   and "kev_due_overdue" in hot["points"]))
    radar = urgency({"cve_id": "CVE-2024-0009", "epss": 0.8,
                     "exposure": "public"}, today=date(2026, 1, 1))
    checks.append(("pre-kev radar flags high epss",
                   radar["pre_kev_radar"]
                   and "cvss" in radar["missing_inputs"]))
    audit = audit_inventory(_fixture_inventory(),
                            today=date(2026, 1, 1))
    checks.append(("audit verdict known-vulnerable",
                   audit["verdict"] == "known-vulnerable"
                   and len(audit["findings"]) == 2))
    checks.append(("exposure ranking public first",
                   audit["findings"][0]["product"] == "nginx"))
    checks.append(("denominator names not-run lanes",
                   any("eol:openssl" in c
                       for c in audit["checks_not_run"])))
    offline = lookup("CVE-2024-0001", today=date(2026, 1, 1))
    checks.append(("offline lookup labels sources not run",
                   offline["checks_run"] == []
                   and len(offline["checks_not_run"]) == 2))
    failures = 0
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(checks) - failures}/{len(checks)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="CVE intelligence: KEV, EPSS, OSV, EOL, "
                    "urgency, exposure ranking. Offline unless "
                    "--fetch.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lookup")
    p.add_argument("cve_id")
    p.add_argument("--fetch", action="store_true")
    p = sub.add_parser("audit")
    p.add_argument("file")
    p.add_argument("--fetch", action="store_true")
    p = sub.add_parser("eol")
    p.add_argument("product")
    p.add_argument("--version")
    p.add_argument("--fetch", action="store_true")
    p = sub.add_parser("match")
    p.add_argument("version")
    p.add_argument("range")
    p = sub.add_parser("refresh")
    p.add_argument("--watch")
    p.add_argument("--interval-hours", type=float, default=6)
    p = sub.add_parser("auto")
    p.add_argument("file")
    p.add_argument("--fetch", action="store_true")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return cmd_self_test()
        if args.cmd == "lookup":
            print(json.dumps(lookup(args.cve_id, fetch=args.fetch),
                             indent=2))
            return 0
        if args.cmd == "audit":
            data = json.loads(Path(args.file).read_text(
                encoding="utf-8"))
            print(json.dumps(audit_inventory(data,
                                             fetch=args.fetch),
                             indent=2))
            return 0
        if args.cmd == "eol":
            if not args.fetch:
                print(json.dumps(
                    {"product": args.product, "status": "not_run",
                     "reason": "offline; pass --fetch for the "
                               "keyless endoflife.date API"},
                    indent=2))
                return 0
            got = fetch_eol(args.product)
            if args.version:
                print(json.dumps(eol_status(
                    args.product, args.version, got["cycles"]),
                    indent=2))
            else:
                print(json.dumps(got, indent=2))
            return 0
        if args.cmd == "refresh":
            watch = {}
            if args.watch:
                watch = json.loads(Path(args.watch).read_text(
                    encoding="utf-8"))
            result = refresh_feeds(
                watch, interval_hours=args.interval_hours)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "auto":
            data = json.loads(Path(args.file).read_text(
                encoding="utf-8"))
            print(json.dumps(auto_pipeline(data,
                                           fetch=args.fetch),
                             indent=2))
            return 0
        if args.cmd == "match":
            print(json.dumps(version_in_range(args.version,
                                              args.range),
                             indent=2))
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
