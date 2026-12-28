#!/usr/bin/env python3
"""Check a draft finding against what a platform already knows.

Every platform keeps a list of issues it has already seen. Filing
one of those again costs triage time and earns a duplicate close.
This module pulls the public part of that list, where a public part
exists, and scores a candidate against it with the local semantic
scoring in dupe_predict.py. Nothing here logs in, and nothing here
asks for a token, a cookie, or a password.

What each platform actually exposes without credentials:

  hackerone   Hacktivity, the public disclosed-report index, through
              the same unauthenticated GraphQL endpoint that powers
              hackerone.com/hacktivity. The endpoint is undocumented,
              so the query can break when HackerOne changes its
              schema. When it breaks, this module says so loudly and
              points at the import path below.
  bugcrowd    CrowdStream, the public accepted-submission feed, as
              unauthenticated JSON at /crowdstream.json, with a
              per-program feed under /engagements/<code>/. The feed
              has no keyword search, and the global feed only covers
              a recent window, so a quiet global feed proves very
              little. Prefer the per-program feed.
  intigriti   No unauthenticated known-issues search. The researcher
              API needs a personal access token, and this module does
              not collect credentials. Search refuses with that
              reason and the import path is the way in.

Manual import is the fallback for every platform, and the only path
for Intigriti. Export what you can see in your own account (a
known-issues list, your past submissions, a program activity export)
as JSON, JSON lines, or CSV, then import the file. Column and field
names are matched loosely, because every export names things a
little differently. Rows with no title and no summary are skipped
and counted, never silently dropped.

Failure stays loud on purpose. An unreachable platform, a 401 or
403, a response that is not JSON, or an empty import all raise
instead of returning an empty list, because an empty list read as
"no duplicates" is exactly how a known issue gets filed again. A
clean check only ever means no close neighbour in the corpus you
actually loaded. Undisclosed reports are invisible here, so a clean
result is a reason to keep writing, never proof of novelty.

Usage:
  platform_dedup.py platforms [--json]
  platform_dedup.py search --platform hackerone --program uber \\
      --query "idor invoice" [--limit 25] [--out records.json]
  platform_dedup.py search --platform bugcrowd --program acme \\
      [--include-undisclosed] [--out records.json]
  platform_dedup.py import --platform intigriti \\
      --file known-issues.csv --program acme --out records.json
  platform_dedup.py check --records records.json \\
      --candidate "stored xss in admin comment moderation"
  platform_dedup.py check --import export.json --platform bugcrowd \\
      --candidate-file draft.md [--top 5] [--json]

Exit codes: 0 ok, 1 check found a likely or possible duplicate,
2 bad input, 3 platform unreachable or no public search available.
Stdlib only, and one search stays small on purpose: one request,
five at most when Bugcrowd paging kicks in, and the record limit
is capped at 100 records, so a duplicate check stays a check and never turns into a crawl.
"""

import argparse
import csv
import io
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dupe_predict  # noqa: E402

PLATFORMS = ("hackerone", "bugcrowd", "intigriti")
MAX_LIMIT = 100
MAX_PAGES = 5
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
USER_AGENT = ("vulnexgg-platform-dedup/1.0 "
              "(local duplicate check, public data only)")
HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")

# Field aliases seen across platform exports and public feeds. The
# first name that carries a value wins.
ALIASES = {
    "id": ("id", "report_id", "submission_id", "uuid", "code",
           "reference", "reference_id"),
    "title": ("title", "name", "vulnerability_title",
              "submission_title", "report_title", "summary_title"),
    "summary": ("summary", "description", "vulnerability_information",
                "details", "body", "report_summary", "impact",
                "submission_state_text"),
    "severity": ("severity", "severity_rating", "priority", "rating",
                 "cvss_severity", "severity_name"),
    "status": ("status", "state", "substate", "submission_state",
               "outcome", "status_name"),
    "cwe": ("cwe", "weakness", "weakness_name", "vulnerability_type",
            "type", "category", "vuln_type"),
    "asset": ("asset", "target", "endpoint", "affected_asset",
              "endpoint_vulnerable_component",
              "endpointvulnerablecomponent", "domain", "scope",
              "asset_identifier"),
    "url": ("url", "report_url", "disclosure_report_url",
            "disclosurereporturl", "link", "href"),
    "date": ("disclosed_at", "disclosedat", "created_at",
             "submitted_at", "closed_at", "date", "reported_at"),
    "program": ("program", "program_name", "team_handle", "engagement",
                "engagement_code", "handle", "company"),
}


class PlatformUnavailable(RuntimeError):
    """The public source could not be read. Never read this as
    "no known issues"; import an export instead."""


def _text(value):
    if value is None:
        return ""
    if isinstance(value, dict):
        for key in ("name", "value", "handle", "title", "id"):
            if value.get(key) not in (None, ""):
                return str(value[key]).strip()
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value if _text(item))
    return str(value).strip()


def _flatten(raw):
    """Merge the nesting platforms wrap records in.

    Hacktivity nodes carry a nested report object, Intigriti exports
    nest the report under detail, and JSON:API style exports put the
    fields under attributes. Outer fields win over nested ones.
    """
    merged = {}
    if not isinstance(raw, dict):
        return merged
    for key in ("detail", "report", "attributes", "node"):
        nested = raw.get(key)
        if isinstance(nested, dict):
            merged.update(_flatten(nested))
    for key, value in raw.items():
        if key in ("detail", "report", "attributes", "node"):
            continue
        if value not in (None, ""):
            merged[key] = value
    team = merged.get("team")
    if isinstance(team, dict) and team.get("handle"):
        merged.setdefault("team_handle", team["handle"])
    return merged


def _pick(flat, field):
    lowered = {str(key).lower().replace(" ", "_"): value
               for key, value in flat.items()}
    for alias in ALIASES[field]:
        value = _text(lowered.get(alias))
        if value:
            return value
    return ""


def normalize_record(raw, platform, program="", source="manual-import"):
    """One raw platform record as one plain dict, or None when the
    record carries nothing a duplicate check could score."""
    if platform not in PLATFORMS:
        raise ValueError(f"unknown platform: {platform} "
                         f"(expected one of {', '.join(PLATFORMS)})")
    flat = _flatten(raw)
    title = _pick(flat, "title")
    summary = _pick(flat, "summary")
    if not title and not summary:
        return None
    record_id = _pick(flat, "id")
    url = _pick(flat, "url")
    if url.startswith("/"):
        base = {"hackerone": "https://hackerone.com",
                "bugcrowd": "https://bugcrowd.com",
                "intigriti": "https://app.intigriti.com"}[platform]
        url = base + url
    if not url and platform == "hackerone" and record_id.isdigit():
        url = f"https://hackerone.com/reports/{record_id}"
    record = {
        "platform": platform,
        "program": _pick(flat, "program") or program,
        "id": record_id,
        "title": title or summary[:120],
        "summary": summary,
        "severity": _pick(flat, "severity"),
        "status": _pick(flat, "status"),
        "cwe": _pick(flat, "cwe"),
        "asset": _pick(flat, "asset"),
        "url": url,
        "date": _pick(flat, "date"),
        "source": source,
    }
    record["text"] = " ".join(
        part for part in (record["title"], record["summary"],
                          record["cwe"], record["asset"],
                          record["severity"], record["status"])
        if part)
    return record


def dedupe_records(records):
    """Drop repeats of the same record, keep first-seen order."""
    seen = set()
    unique = []
    for record in records:
        key = (record["platform"],
               record["id"] or record["url"]
               or record["title"].lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique


def extract_items(payload):
    """Find the record list inside a platform response envelope."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in ("records", "submissions", "reports", "known_issues",
                "results", "items", "data", "nodes", "edges"):
        value = payload.get(key)
        if isinstance(value, list):
            return [item.get("node", item) if isinstance(item, dict)
                    else item for item in value]
        if isinstance(value, dict):
            found = extract_items(value)
            if found:
                return found
    # GraphQL envelopes nest deeper: data.search.nodes and friends.
    for value in payload.values():
        if isinstance(value, dict):
            found = extract_items(value)
            if found:
                return found
    return []


def fetch_json(url, payload=None, timeout=20):
    """One unauthenticated request. No auth header is ever set.

    Raises PlatformUnavailable on any failure so callers cannot
    mistake a dead endpoint for an empty known-issues list.
    """
    data = None
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        hint = ("it wants credentials, and this tool does not "
                "collect any; export from your own account and use "
                "the import command" if exc.code in (401, 403)
                else "export from your own account and use the "
                     "import command")
        raise PlatformUnavailable(
            f"{url} answered HTTP {exc.code}; {hint}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise PlatformUnavailable(
            f"could not reach {url}: {exc}; export from your own "
            "account and use the import command") from exc
    if len(body) > MAX_RESPONSE_BYTES:
        raise PlatformUnavailable(
            f"{url} returned more than {MAX_RESPONSE_BYTES} bytes; "
            "narrow the search or import an export file")
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise PlatformUnavailable(
            f"{url} did not return JSON ({exc}); the public "
            "endpoint may have changed, so import an export file "
            "instead") from exc


def _check_handle(program):
    if program and not HANDLE.match(program):
        raise ValueError(f"program handle looks wrong: {program!r} "
                         "(letters, digits, dot, dash, underscore)")
    return program


def _check_limit(limit):
    if not 1 <= int(limit) <= MAX_LIMIT:
        raise ValueError(f"limit must be 1..{MAX_LIMIT}, got {limit}")
    return int(limit)


# ------------------------------------------------------------- adapters

HACKTIVITY_QUERY = """
query HacktivitySearchQuery($queryString: String!, $from: Int,
                            $size: Int, $sort: SortInput!) {
  search(index: CompleteHacktivityReportIndex,
         query_string: $queryString, from: $from, size: $size,
         sort: $sort) {
    total_count
    nodes {
      ... on HacktivityDocument {
        id
        severity_rating
        cwe
        disclosed_at
        latest_disclosable_activity_at
        team { handle name }
        report { id title substate disclosed_at url }
      }
    }
  }
}
""".strip()


def search_hackerone(query="", program="", limit=25, timeout=20,
                     base_url="https://hackerone.com", fetch=None):
    """Public disclosed reports from Hacktivity, no credentials."""
    _check_handle(program)
    limit = _check_limit(limit)
    parts = []
    if program:
        parts.append(f"team_handle:{program}")
    if query.strip():
        parts.append(f"({query.strip()})" if parts else query.strip())
    if not parts:
        raise ValueError("give --program, --query, or both; this "
                         "tool will not scrape all of Hacktivity")
    payload = {
        "query": HACKTIVITY_QUERY,
        "variables": {
            "queryString": " AND ".join(parts),
            "from": 0,
            "size": limit,
            "sort": {"field": "latest_disclosable_activity_at",
                     "direction": "DESC"},
        },
    }
    fetch = fetch or fetch_json
    answer = fetch(base_url.rstrip("/") + "/graphql",
                   payload=payload, timeout=timeout)
    if isinstance(answer, dict) and answer.get("errors"):
        messages = "; ".join(
            str(err.get("message", err))[:200]
            for err in answer["errors"] if isinstance(err, dict))
        raise PlatformUnavailable(
            "HackerOne Hacktivity GraphQL refused the query "
            f"({messages or 'unknown error'}). The endpoint is "
            "undocumented and its schema may have changed; export "
            "from your own account and use the import command")
    records = [normalize_record(item, "hackerone", program=program,
                                source="public-api")
               for item in extract_items(answer)]
    return dedupe_records([r for r in records if r])[:limit]


def search_bugcrowd(query="", program="", limit=25, timeout=20,
                    base_url="https://bugcrowd.com", fetch=None,
                    include_undisclosed=False):
    """Public CrowdStream rows, per program when a program is given.

    CrowdStream has no keyword search. With a query and no program
    the global recent feed is filtered locally, and the caller is
    told through the result metadata how thin that evidence is.
    """
    _check_handle(program)
    limit = _check_limit(limit)
    fetch = fetch or fetch_json
    base = base_url.rstrip("/")
    if program:
        path = f"/engagements/{urllib.parse.quote(program)}" \
               "/crowdstream.json"
    else:
        path = "/crowdstream.json"
    records = []
    for page in range(1, MAX_PAGES + 1):
        params = {"page": page}
        if not include_undisclosed:
            params["filter_by"] = "disclosures"
        url = f"{base}{path}?{urllib.parse.urlencode(params)}"
        answer = fetch(url, timeout=timeout)
        items = extract_items(answer)
        if not items:
            break
        for item in items:
            record = normalize_record(item, "bugcrowd",
                                      program=program,
                                      source="public-api")
            if record:
                records.append(record)
        if len(records) >= limit:
            break
    records = dedupe_records(records)
    if query.strip():
        terms = [t for t in re.split(r"\W+", query.lower()) if t]
        records = [r for r in records
                   if any(term in r["text"].lower()
                          or term in r["program"].lower()
                          for term in terms)]
    return records[:limit]


def search_intigriti(query="", program="", limit=25, timeout=20,
                     base_url="", fetch=None):
    """Refuse plainly. Intigriti known issues sit behind a token."""
    raise PlatformUnavailable(
        "intigriti has no unauthenticated known-issues search; the "
        "researcher API needs a personal access token and this tool "
        "does not collect credentials. Export the known-issues list "
        "or your submission history from your own account as JSON "
        "or CSV, then run: platform_dedup.py import "
        "--platform intigriti --file <export>")


ADAPTERS = {
    "hackerone": {
        "search": search_hackerone,
        "public_search": True,
        "note": "Hacktivity disclosed reports, unauthenticated "
                "GraphQL, undocumented schema",
    },
    "bugcrowd": {
        "search": search_bugcrowd,
        "public_search": True,
        "note": "CrowdStream JSON feed, per-program preferred, "
                "global feed is a recent window only",
    },
    "intigriti": {
        "search": search_intigriti,
        "public_search": False,
        "note": "no unauthenticated known-issues search, "
                "manual import only",
    },
}


def public_url(platform, program=""):
    """The human page a hunter can open to eyeball known issues."""
    _check_handle(program)
    if platform == "hackerone":
        return (f"https://hackerone.com/{program}/hacktivity"
                if program else "https://hackerone.com/hacktivity")
    if platform == "bugcrowd":
        return (f"https://bugcrowd.com/engagements/{program}"
                if program else "https://bugcrowd.com/crowdstream")
    if platform == "intigriti":
        return "https://app.intigriti.com/programs"
    raise ValueError(f"unknown platform: {platform}")


def search(platform, query="", program="", limit=25, timeout=20,
           base_url="", fetch=None, include_undisclosed=False):
    if platform not in ADAPTERS:
        raise ValueError(f"unknown platform: {platform} "
                         f"(expected one of {', '.join(PLATFORMS)})")
    adapter = ADAPTERS[platform]["search"]
    kwargs = {"query": query, "program": program, "limit": limit,
              "timeout": timeout, "fetch": fetch}
    if base_url:
        kwargs["base_url"] = base_url
    if platform == "bugcrowd":
        kwargs["include_undisclosed"] = include_undisclosed
    return adapter(**kwargs)


# --------------------------------------------------------------- import

def import_records(path, platform, program=""):
    """Read a JSON, JSON-lines, or CSV export the hunter made.

    Returns (records, skipped) where skipped lists every row that
    carried nothing scoreable, with its row number and the reason.
    Raises ValueError when the file cannot be read as an export at
    all, or when it yields zero usable records.
    """
    if platform not in PLATFORMS:
        raise ValueError(f"unknown platform: {platform} "
                         f"(expected one of {', '.join(PLATFORMS)})")
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"import file not found: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    suffix = path.suffix.lower()
    rows = []
    if suffix == ".csv":
        try:
            dialect = csv.Sniffer().sniff(text[:4096],
                                          delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        if not reader.fieldnames:
            raise ValueError(f"{path} has no CSV header row")
        rows = list(reader)
    elif suffix in (".jsonl", ".ndjson"):
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{path} line {number} is not JSON: {exc}"
                ) from exc
    else:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{path} is not JSON or CSV this tool can read: "
                f"{exc}") from exc
        rows = extract_items(payload)
        if not rows and isinstance(payload, dict) and payload:
            rows = [payload]
    records = []
    skipped = []
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            skipped.append({"row": number,
                            "reason": "row is not an object"})
            continue
        record = normalize_record(row, platform, program=program,
                                  source="manual-import")
        if record is None:
            skipped.append({"row": number,
                            "reason": "no title or summary field"})
        else:
            records.append(record)
    records = dedupe_records(records)
    if not records:
        raise ValueError(
            f"{path} yielded zero usable records "
            f"({len(skipped)} rows skipped). An empty import is not "
            "evidence that the platform has no known issues; check "
            "the export format and try again")
    return records, skipped


def save_records(path, records, platform=""):
    payload = {"tool": "platform_dedup.py", "version": 1,
               "platform": platform, "count": len(records),
               "records": records}
    Path(path).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return payload


def load_records(path):
    """Read back a file written by save_records, or a bare list."""
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"records file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not JSON: {exc}") from exc
    rows = extract_items(payload)
    records = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("platform") in PLATFORMS and row.get("title"):
            record = dict(row)
            record.setdefault("text", " ".join(
                str(record.get(key, "")) for key in
                ("title", "summary", "cwe", "asset")))
            records.append(record)
    if not records:
        raise ValueError(
            f"{path} holds zero normalized records. Run search or "
            "import first; checking against nothing would read as "
            "novel and prove nothing")
    return dedupe_records(records)


# ---------------------------------------------------------------- check

def check_candidate(candidate, records, top=5):
    """Score a candidate against known-issue records.

    Scoring is dupe_predict.predict over the records, so the bands
    mean the same thing here as everywhere else in the machine.
    The result always states the corpus it read, because a clean
    band over twelve records and a clean band over twelve hundred
    are different kinds of evidence.
    """
    if not candidate or not candidate.strip():
        raise ValueError("candidate text is empty")
    if not records:
        raise ValueError(
            "no known-issue records loaded; an unchecked candidate "
            "is not a novel candidate")
    docs = [{
        "id": f"{r['platform']}:{r['id'] or r['url'] or r['title']}",
        "title": r["title"],
        "source": f"{r['platform']}-{r['source']}",
        "text": r.get("text") or r["title"],
        "meta": {key: r.get(key, "") for key in
                 ("platform", "program", "id", "severity", "status",
                  "cwe", "asset", "url", "date", "source")},
    } for r in records]
    result = dupe_predict.predict(candidate, docs=docs, top=top)
    wanted = re.sub(r"\W+", " ", candidate.lower()).strip()
    for neighbour in result["neighbours"]:
        title = re.sub(r"\W+", " ",
                       neighbour["title"].lower()).strip()
        neighbour["exact_title_match"] = bool(
            wanted and title and wanted == title)
    platforms = sorted({r["platform"] for r in records})
    sources = sorted({r["source"] for r in records})
    result["platforms"] = platforms
    result["sources"] = sources
    result["caveat"] = (
        f"scored against {len(records)} known-issue records from "
        f"{', '.join(platforms)} ({', '.join(sources)}). "
        "Undisclosed reports are not in this corpus, so a clean "
        "band means no close neighbour here, not proof the "
        "platform has never seen it")
    return result


def render_records(records):
    lines = [f"{len(records)} known-issue records"]
    for record in records:
        bits = [record["platform"]]
        if record["program"]:
            bits.append(record["program"])
        if record["severity"]:
            bits.append(record["severity"])
        if record["status"]:
            bits.append(record["status"])
        lines.append(f"- [{', '.join(bits)}] {record['title']}")
        if record["url"]:
            lines.append(f"  {record['url']}")
    return "\n".join(lines) + "\n"


def render_check(result):
    lines = [f"Band: {result['band']} "
             f"(top score {result['top_score']:.4f}, corpus "
             f"{result['corpus_size']} records)"]
    for neighbour in result["neighbours"]:
        meta = neighbour.get("meta") or {}
        lines.append(
            f"- {neighbour['score']:.4f} [{meta.get('platform', '?')}"
            f"{'/' + meta['program'] if meta.get('program') else ''}] "
            f"{neighbour['title']}")
        lines.append(f"  {neighbour['reason']}")
        if neighbour.get("exact_title_match"):
            lines.append("  exact title match")
        if meta.get("url"):
            lines.append(f"  {meta['url']}")
    lines.append(result["caveat"])
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ CLI

def _add_search_args(parser):
    parser.add_argument("--platform", required=True,
                        choices=PLATFORMS)
    parser.add_argument("--program", default="")
    parser.add_argument("--query", default="")
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--base-url", default="",
                        help="override the platform base URL, for "
                             "mirrors and local tests")
    parser.add_argument("--include-undisclosed",
                        action="store_true",
                        help="bugcrowd only: keep undisclosed "
                             "CrowdStream rows too")
    parser.add_argument("--out", default="")
    parser.add_argument("--json", action="store_true")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Known-issue duplicate check for HackerOne, "
                    "Bugcrowd, and Intigriti. Public data and "
                    "manual imports only, no credentials.")
    sub = parser.add_subparsers(dest="command", required=True)

    platforms = sub.add_parser("platforms",
                               help="what each adapter can read")
    platforms.add_argument("--json", action="store_true")

    search_cmd = sub.add_parser("search",
                                help="fetch public known issues")
    _add_search_args(search_cmd)

    import_cmd = sub.add_parser("import",
                                help="normalize a JSON/CSV export")
    import_cmd.add_argument("--platform", required=True,
                            choices=PLATFORMS)
    import_cmd.add_argument("--file", required=True)
    import_cmd.add_argument("--program", default="")
    import_cmd.add_argument("--out", default="")
    import_cmd.add_argument("--json", action="store_true")

    check_cmd = sub.add_parser(
        "check", help="score a candidate against known issues")
    check_cmd.add_argument("--records", default="",
                           help="normalized records from search "
                                "or import --out")
    check_cmd.add_argument("--import", dest="import_file",
                           default="",
                           help="raw JSON/CSV export to import "
                                "on the fly")
    check_cmd.add_argument("--platform", default="",
                           choices=("",) + PLATFORMS)
    check_cmd.add_argument("--program", default="")
    check_cmd.add_argument("--candidate", default="")
    check_cmd.add_argument("--candidate-file", default="")
    check_cmd.add_argument("--top", type=int, default=5)
    check_cmd.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "platforms":
            info = {name: {"public_search": data["public_search"],
                           "note": data["note"],
                           "public_url": public_url(name)}
                    for name, data in ADAPTERS.items()}
            if args.json:
                print(json.dumps(info, indent=2))
            else:
                for name, data in info.items():
                    mode = ("public search" if data["public_search"]
                            else "import only")
                    print(f"{name}: {mode}. {data['note']}")
                    print(f"  {data['public_url']}")
            return 0

        if args.command == "search":
            records = search(
                args.platform, query=args.query,
                program=args.program, limit=args.limit,
                timeout=args.timeout, base_url=args.base_url,
                include_undisclosed=args.include_undisclosed)
            if not records:
                print("the public feed answered with zero matching "
                      "records. That is a thin result, not proof "
                      "of novelty; the feed only shows disclosed "
                      "or recent activity. Import an export for a "
                      "stronger check.", file=sys.stderr)
            if args.out:
                save_records(args.out, records, args.platform)
            if args.json:
                print(json.dumps(records, indent=2,
                                 ensure_ascii=False))
            else:
                print(render_records(records), end="")
                if args.out:
                    print(f"saved to {args.out}")
            return 0

        if args.command == "import":
            records, skipped = import_records(
                args.file, args.platform, program=args.program)
            if args.out:
                save_records(args.out, records, args.platform)
            if args.json:
                print(json.dumps(
                    {"records": records, "skipped": skipped},
                    indent=2, ensure_ascii=False))
            else:
                print(render_records(records), end="")
                for skip in skipped:
                    print(f"skipped row {skip['row']}: "
                          f"{skip['reason']}")
                if args.out:
                    print(f"saved to {args.out}")
            return 0

        # check
        if bool(args.records) == bool(args.import_file):
            parser.error("check needs exactly one of --records or "
                         "--import")
        if args.import_file and not args.platform:
            parser.error("check --import also needs --platform")
        if bool(args.candidate) == bool(args.candidate_file):
            parser.error("check needs exactly one of --candidate "
                         "or --candidate-file")
        candidate = args.candidate
        if args.candidate_file:
            candidate = Path(args.candidate_file).read_text(
                encoding="utf-8", errors="replace")
        if args.records:
            records = load_records(args.records)
        else:
            records, _skipped = import_records(
                args.import_file, args.platform,
                program=args.program)
        result = check_candidate(candidate, records, top=args.top)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(render_check(result), end="")
        return 1 if result["band"] in ("likely-dupe",
                                       "possible-dupe") else 0
    except PlatformUnavailable as exc:
        print(f"platform unavailable: {exc}", file=sys.stderr)
        return 3
    except (ValueError, OSError) as exc:
        print(f"bad input: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
