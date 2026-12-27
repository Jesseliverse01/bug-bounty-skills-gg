#!/usr/bin/env python3
"""jsmine.py - mine API endpoints and (redacted) secrets from JS files.

Usage:
    jsmine.py <js.txt> <outdir>

js.txt holds one JS URL per line (blank lines and lines starting with '#'
are ignored). http:// and https:// URLs are fetched (127.0.0.1 included);
a line that is an existing local file path, or a file:// URL pointing at
one, is read directly from disk (handy for local tests).

Caps: at most 100 files, at most 2 MiB read per file, 10s fetch timeout.
A failed fetch is reported on stderr and skipped; the run still exits 0.
Wrong arguments exit 2.

Outputs (always created, even when empty):
    <outdir>/js-endpoints.txt  one endpoint path per line, deduped, sorted
    <outdir>/js-secrets.txt    pattern<TAB>redacted<TAB>source, sorted

Secrets are never written in full: only the first 4 and last 4 characters
are shown, joined by '***'. The source is the URL/path from js.txt with
any query string or fragment stripped.

Python 3 standard library only.
"""

import os
import re
import sys
import urllib.parse
import urllib.request

MAX_FILES = 100
MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per file
TIMEOUT = 10  # seconds per fetch
USER_AGENT = "jsmine/1.0"

# ---------------------------------------------------------------- endpoints

_QUOTED_RES = (
    re.compile(r"'([^'\n]{1,2048})'"),
    re.compile(r'"([^"\n]{1,2048})"'),
    re.compile(r"`([^`]{1,2048})`", re.DOTALL),
)
# API-ish paths appearing outside quotes (comments, concatenation, ...).
_BARE_API_RE = re.compile(
    r"(?<![\w/])/(?:api|v\d+|graphql|rest)(?:/[A-Za-z0-9_\-./~%{}:]*)?"
    r"(?![A-Za-z0-9_\-./~%{}:$])"
)
_TEMPLATE_PARAM_RE = re.compile(r"\$\{[^}]*\}")
_RELATIVE_API_RE = re.compile(r"(?:api|v\d+)/")
_PATH_RE = re.compile(r"/[A-Za-z0-9_\-./~%{}:]+")
_STATIC_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|txt|xml|"
    r"html?|webp|avif|mp4|webm|mp3|wav|pdf|zip|gz)$",
    re.IGNORECASE,
)


def _clean_endpoint(raw):
    """Normalize a candidate string to an endpoint path, or return None."""
    s = _TEMPLATE_PARAM_RE.sub("{param}", raw.strip())
    if not s:
        return None
    if s.startswith(("http://", "https://")):
        s = urllib.parse.urlsplit(s).path
    elif s.startswith("//"):
        s = urllib.parse.urlsplit("https:" + s).path
    elif _RELATIVE_API_RE.match(s):
        s = "/" + s
    elif not s.startswith("/"):
        return None
    s = s.split("?", 1)[0].split("#", 1)[0]
    s = re.sub(r"/{2,}", "/", s)
    if len(s) > 1:
        s = s.rstrip("/.")
    if len(s) < 2 or not _PATH_RE.fullmatch(s):
        return None
    if ".." in s or not any(c.isalpha() for c in s):
        return None
    if _STATIC_EXT_RE.search(s):
        return None
    return s


def extract_endpoints(text):
    endpoints = set()
    for regex in _QUOTED_RES:
        for match in regex.finditer(text):
            cleaned = _clean_endpoint(match.group(1))
            if cleaned:
                endpoints.add(cleaned)
    for match in _BARE_API_RE.finditer(text):
        cleaned = _clean_endpoint(match.group(0))
        if cleaned:
            endpoints.add(cleaned)
    return endpoints


# ------------------------------------------------------------------ secrets

# (pattern name, regex). If the regex has a capture group, group 1 (or the
# last non-None group) is the secret value; otherwise the whole match is.
# Specific patterns come first so a value already claimed by one of them is
# not reported again by the generic assignment pattern.
_SECRET_PATTERNS = (
    ("openai_sk", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("stripe_key", re.compile(r"\b[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
        r"\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+([A-Za-z0-9_\-\.=]{16,})")),
    ("generic_assignment", re.compile(
        r"""(?i)['"]?\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token"""
        r"""|client[_-]?secret|secret|token|password|passwd|private[_-]?key)"""
        r"""\b['"]?\s*[:=]\s*['"`]([A-Za-z0-9_\-\./+=]{16,256})['"`]""")),
)

# Values that are obviously not real secrets.
_PLACEHOLDER_RE = re.compile(r"^(?:x+|\*+|\.+|-+|<[^>]*>|\$\{[^}]*\})$",
                             re.IGNORECASE)


def _redact(value):
    if len(value) <= 8:
        return value[:2] + "***" + value[-2:]
    return value[:4] + "***" + value[-4:]


def extract_secrets(text, source):
    """Return a set of 'pattern<TAB>redacted<TAB>source' lines."""
    lines = set()
    seen_values = set()
    for name, regex in _SECRET_PATTERNS:
        for match in regex.finditer(text):
            groups = [g for g in match.groups() if g is not None]
            value = groups[-1] if groups else match.group(0)
            if len(value) < 16 or _PLACEHOLDER_RE.match(value):
                continue
            if len(set(value)) == 1:
                continue
            if value in seen_values:
                continue
            seen_values.add(value)
            label = name
            if name == "generic_assignment" and len(groups) >= 2:
                label = "generic_assignment:" + groups[0].lower()
            lines.add("%s\t%s\t%s" % (label, _redact(value), source))
    return lines


# -------------------------------------------------------------------- input

def _source_label(entry):
    """Source name for output: the entry minus any query/fragment."""
    if entry.startswith(("http://", "https://")):
        parts = urllib.parse.urlsplit(entry)
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, "", ""))
    return entry


def _read_local(path):
    with open(path, "rb") as handle:
        return handle.read(MAX_BYTES)


def fetch(entry):
    """Return the decoded text of one entry, or raise on failure."""
    if os.path.isfile(entry):
        return _read_local(entry).decode("utf-8", "replace")
    if entry.startswith("file://"):
        path = urllib.parse.unquote(urllib.parse.urlsplit(entry).path)
        if not os.path.isfile(path):
            raise OSError("file not found: %s" % path)
        return _read_local(path).decode("utf-8", "replace")
    scheme = urllib.parse.urlsplit(entry).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("unsupported scheme (http/https only): %s" % entry)
    request = urllib.request.Request(entry, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        data = response.read(MAX_BYTES)
    return data.decode("utf-8", "replace")


def main(argv):
    if len(argv) != 3:
        print("usage: jsmine.py <js.txt> <outdir>", file=sys.stderr)
        return 2
    list_path, outdir = argv[1], argv[2]
    if not os.path.isfile(list_path):
        print("error: js list not found: %s" % list_path, file=sys.stderr)
        return 2
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as exc:
        print("error: cannot create outdir %s: %s" % (outdir, exc),
              file=sys.stderr)
        return 2

    with open(list_path, "r", encoding="utf-8", errors="replace") as handle:
        entries = [line.strip() for line in handle]
    entries = [e for e in entries if e and not e.startswith("#")]
    if len(entries) > MAX_FILES:
        print("warning: %d entries, only first %d processed"
              % (len(entries), MAX_FILES), file=sys.stderr)
        entries = entries[:MAX_FILES]

    endpoints = set()
    secrets = set()
    ok = 0
    for entry in entries:
        try:
            text = fetch(entry)
        except Exception as exc:  # partial failure must not fail the run
            print("warning: skip %s: %s" % (_source_label(entry), exc),
                  file=sys.stderr)
            continue
        ok += 1
        endpoints |= extract_endpoints(text)
        secrets |= extract_secrets(text, _source_label(entry))

    endpoints_path = os.path.join(outdir, "js-endpoints.txt")
    secrets_path = os.path.join(outdir, "js-secrets.txt")
    with open(endpoints_path, "w", encoding="utf-8") as handle:
        for endpoint in sorted(endpoints):
            handle.write(endpoint + "\n")
    with open(secrets_path, "w", encoding="utf-8") as handle:
        for line in sorted(secrets):
            handle.write(line + "\n")

    print("jsmine: files ok %d/%d, endpoints %d, secrets %d"
          % (ok, len(entries), len(endpoints), len(secrets)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
