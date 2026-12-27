#!/usr/bin/env python3
"""Signup adapters that sit next to provision_accounts.py.

That tool covers the standard shapes. Real programs keep inventing
their own, so these adapters cover the awkward ones:

  * CustomFormAdapter: a signup form whose fields are named whatever
    the app felt like. You map logical names (email, password, name)
    to the real field name, id, or label text. Hidden fields such as
    CSRF tokens ride along untouched, selects and checkboxes keep
    their page values unless the mapping overrides them.
  * OAuthConsentStop: recognises a provider consent screen and stops
    there. It returns the authorize URL with state and code values
    redacted, and never submits an approval. Approving consent is
    the operator's click, once, in their own browser.
  * MagicLinkAdapter: requests a sign-in link, pulls it out of the
    inbox message, checks it stays on the target host, and opens it.
  * IMAP parsing: parse_message() turns raw RFC822 bytes (multipart,
    quoted-printable, HTML parts) into subject, text, links, and
    one-time codes. fetch_imap_messages() reads a mailbox with
    imaplib; the password comes from an environment variable only.

CAPTCHA is a hard stop everywhere here. detect_captcha() returning a
hit means status "manual_captcha" and nothing is submitted. There is
no solver, no token replay, and no bypass probe in this file.

Scope: loopback only by default. Anything else needs a scopeguard
scope file naming the target, passed to each adapter. Sessions are
returned as cookie names plus the live opener for the caller; cookie
values and passwords are never printed by this module.

This file is an adapter library, not a replacement provisioner.
provision_accounts.py keeps owning account state and credentials.
"""

import email
import email.policy
import imaplib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_CAPTCHA_RE = re.compile(
    r"captcha|recaptcha|hcaptcha|turnstile|are you human|"
    r"g-recaptcha|h-captcha|cf-turnstile", re.I)
_CONSENT_RE = re.compile(
    r"authorize|consent|allow access|grant access|approve|"
    r"sign in with|continue with", re.I)
_OAUTH_HOSTS = ("accounts.google.com", "github.com", "gitlab.com",
                "login.microsoftonline.com", "appleid.apple.com",
                "facebook.com", "discord.com")


def check_scope(url, scope_file=None):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {url!r}")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded credentials are refused")
    if scope_file:
        from scopeguard import Scope
        decision = Scope.from_file(scope_file).check(url)
        if not decision.allowed:
            raise ValueError(f"out of scope: {decision.reason}")
        return
    if parts.hostname.lower() not in _LOOPBACK:
        raise ValueError(
            f"{parts.hostname} is not loopback; pass a scope file naming it")


def detect_captcha(html):
    return bool(_CAPTCHA_RE.search(html or ""))


def redact_oauth_url(url):
    parts = urllib.parse.urlsplit(url)
    query = []
    for name, value in urllib.parse.parse_qsl(parts.query,
                                              keep_blank_values=True):
        if name.lower() in ("state", "code", "code_verifier", "nonce",
                            "access_token", "id_token"):
            value = "[REDACTED]"
        query.append((name, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(query), ""))


class Session:
    """Cookie-aware opener. Values stay inside; names are reportable."""

    def __init__(self):
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, url, data=None, headers=None, scope_file=None):
        check_scope(url, scope_file)
        body = None
        final_headers = {"User-Agent": "provision-adapters/1.0"}
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
            final_headers["Content-Type"] = "application/x-www-form-urlencoded"
        final_headers.update(headers or {})
        request = urllib.request.Request(url, data=body, headers=final_headers)
        try:
            with self.opener.open(request, timeout=15) as response:
                return {"status": response.status, "url": response.geturl(),
                        "body": response.read(2 * 1024 * 1024).decode(
                            "utf-8", "replace"),
                        "headers": dict(response.headers.items())}
        except urllib.error.HTTPError as exc:
            return {"status": exc.code, "url": url,
                    "body": exc.read(2 * 1024 * 1024).decode("utf-8", "replace"),
                    "headers": dict(exc.headers.items()) if exc.headers else {}}

    def cookie_names(self):
        return sorted({cookie.name for cookie in self.jar})


# ------------------------------------------------------------ custom form

class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None
        self._label_for = None
        self._label_text = []
        self.labels = {}
        self._select = None
        self._option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = {"action": attrs.get("action", ""),
                            "method": attrs.get("method", "get").lower(),
                            "fields": []}
            self.forms.append(self.current)
        elif tag == "label":
            self._label_for = attrs.get("for")
            self._label_text = []
        elif tag == "input" and self.current is not None and attrs.get("name"):
            self.current["fields"].append({
                "name": attrs["name"], "id": attrs.get("id", ""),
                "type": attrs.get("type", "text").lower(),
                "value": attrs.get("value", ""),
                "checked": "checked" in attrs,
                "autocomplete": attrs.get("autocomplete", "")})
        elif tag == "textarea" and self.current is not None and attrs.get("name"):
            self.current["fields"].append({
                "name": attrs["name"], "id": attrs.get("id", ""),
                "type": "textarea", "value": "", "checked": False,
                "autocomplete": ""})
        elif tag == "select" and self.current is not None and attrs.get("name"):
            self._select = {"name": attrs["name"], "id": attrs.get("id", ""),
                            "type": "select", "value": "", "options": [],
                            "checked": False, "autocomplete": ""}
            self.current["fields"].append(self._select)
        elif tag == "option" and self._select is not None:
            self._option = {"value": attrs.get("value", ""),
                            "selected": "selected" in attrs, "text": ""}

    def handle_data(self, data):
        if self._label_for is not None:
            self._label_text.append(data)
        if self._option is not None:
            self._option["text"] += data

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None
        elif tag == "label" and self._label_for:
            self.labels[self._label_for] = "".join(self._label_text).strip()
            self._label_for = None
        elif tag == "option" and self._option is not None:
            if not self._option["value"]:
                self._option["value"] = self._option["text"].strip()
            self._select["options"].append(self._option)
            if self._option["selected"] or not self._select["value"]:
                self._select["value"] = self._option["value"]
            self._option = None
        elif tag == "select":
            self._select = None


def parse_forms(html):
    parser = _FormParser()
    parser.feed(html or "")
    for form in parser.forms:
        for field in form["fields"]:
            field["label"] = parser.labels.get(field.get("id", ""), "")
    return parser.forms


def _field_matches(field, wanted):
    wanted_low = wanted.lower()
    return (field["name"] == wanted or field.get("id") == wanted
            or wanted_low in field.get("label", "").lower()
            or wanted_low == field["name"].lower())


class CustomFormAdapter:
    """Fill a signup form through an explicit logical->field mapping.

    mapping: {"email": "usr_email_addr", "password": "pwd_field", ...}
    A mapping value matches a field by name, by id, or by label text.
    profile: {"email": "...", "password": "...", ...} values to send.
    """

    def __init__(self, mapping, scope_file=None):
        self.mapping = dict(mapping)
        self.scope_file = scope_file
        self.session = Session()

    def plan(self, html, page_url):
        """Resolve the mapping against the page. No request is made."""
        forms = parse_forms(html)
        if not forms:
            return {"status": "no_form"}
        # The form that contains the most mapped fields wins.
        best, best_hits = None, -1
        for form in forms:
            hits = sum(1 for wanted in self.mapping.values()
                       if any(_field_matches(f, wanted) for f in form["fields"]))
            if hits > best_hits:
                best, best_hits = form, hits
        resolved, missing = {}, []
        for logical, wanted in self.mapping.items():
            field = next((f for f in best["fields"]
                          if _field_matches(f, wanted)), None)
            if field is None:
                missing.append(logical)
            else:
                resolved[logical] = field["name"]
        return {"status": "planned" if not missing else "missing_fields",
                "action": urllib.parse.urljoin(page_url, best["action"] or page_url),
                "method": best["method"].upper(),
                "resolved": resolved, "missing": missing,
                "form": best}

    def submit(self, page_url, profile):
        page = self.session.request(page_url, scope_file=self.scope_file)
        if detect_captcha(page["body"]):
            return {"status": "manual_captcha",
                    "detail": "CAPTCHA on the signup page; a human "
                              "completes this step. Nothing submitted."}
        plan = self.plan(page["body"], page["url"])
        if plan["status"] != "planned":
            return {k: v for k, v in plan.items() if k != "form"}
        data = {}
        for field in plan["form"]["fields"]:
            if field["type"] in ("submit", "button", "image", "file"):
                continue
            if field["type"] in ("checkbox", "radio"):
                if field["checked"]:
                    data[field["name"]] = field["value"] or "on"
                continue
            data[field["name"]] = field["value"]
        for logical, field_name in plan["resolved"].items():
            if logical in profile:
                data[field_name] = profile[logical]
        if plan["method"] == "GET":
            url = plan["action"] + "?" + urllib.parse.urlencode(data)
            result = self.session.request(url, scope_file=self.scope_file)
        else:
            result = self.session.request(plan["action"], data=data,
                                          scope_file=self.scope_file)
        if detect_captcha(result["body"]):
            return {"status": "manual_captcha",
                    "detail": "CAPTCHA after submit; stopping for a human.",
                    "http_status": result["status"]}
        return {"status": "submitted", "http_status": result["status"],
                "final_url": result["url"],
                "resolved": plan["resolved"],
                "cookie_names": self.session.cookie_names(),
                "body_snippet": result["body"][:300]}


# ------------------------------------------------------------ OAuth stop

class OAuthConsentStop:
    """Detect a consent screen and stop. Approval is never submitted."""

    def __init__(self, scope_file=None):
        self.scope_file = scope_file
        self.session = Session()

    @staticmethod
    def looks_like_consent(url, html=""):
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if host in _OAUTH_HOSTS and re.search(
                r"oauth|authorize|consent", parts.path, re.I):
            return True
        if re.search(r"/oauth2?/(authorize|consent)|/authorize\b",
                     parts.path, re.I):
            return True
        # A page with an approve/allow form and OAuth parameters.
        query = urllib.parse.parse_qs(parts.query)
        if "client_id" in query and _CONSENT_RE.search(html or ""):
            return True
        return bool(re.search(
            r"<form[^>]+action=[\"'][^\"']*(approve|consent|authorize)",
            html or "", re.I))

    def start(self, authorize_url):
        """Fetch the authorize URL once. Whatever comes back, the
        result is a stop: either consent is waiting for the operator,
        or the flow needs eyes before anyone clicks anything."""
        check_scope(authorize_url, self.scope_file)
        result = self.session.request(authorize_url,
                                      scope_file=self.scope_file)
        consent = self.looks_like_consent(result["url"], result["body"])
        return {
            "status": "manual_consent" if consent else "manual_review",
            "authorize_url": redact_oauth_url(authorize_url),
            "landed_url": redact_oauth_url(result["url"]),
            "http_status": result["status"],
            "detail": ("consent screen reached; the operator approves "
                       "once in their own browser. Nothing was approved."
                       if consent else
                       "no consent screen recognised; stopping for "
                       "manual review instead of guessing."),
            "cookie_names": self.session.cookie_names(),
        }


# ------------------------------------------------------------ mail parsing

_LINK_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_CODE_RE = re.compile(r"\b(\d{6})\b")


def parse_message(raw):
    """Raw RFC822 bytes -> subject, sender, text, links, codes."""
    if isinstance(raw, str):
        raw = raw.encode()
    message = email.message_from_bytes(raw, policy=email.policy.default)
    texts, htmls = [], []
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                texts.append(part.get_content())
            elif content_type == "text/html":
                htmls.append(part.get_content())
    elif message.get_content_type() == "text/html":
        htmls.append(message.get_content())
    else:
        try:
            texts.append(message.get_content())
        except Exception:
            payload = message.get_payload(decode=True) or b""
            texts.append(payload.decode("utf-8", "replace"))
    text = "\n".join(texts)
    links = []
    for chunk in [text] + htmls:
        for match in _LINK_RE.finditer(chunk):
            link = match.group(0).rstrip(".,;")
            if link not in links:
                links.append(link)
    codes = []
    for match in _CODE_RE.finditer(text):
        if match.group(1) not in codes:
            codes.append(match.group(1))
    return {"subject": str(message.get("Subject", "")),
            "from": str(message.get("From", "")),
            "to": str(message.get("To", "")),
            "text": text, "links": links, "codes": codes}


def fetch_imap_messages(host, port, username, password_env,
                        mailbox="INBOX", search="ALL", limit=10,
                        use_ssl=True):
    """Read recent messages over IMAP. Password from the env only."""
    password = os.environ.get(password_env)
    if not password:
        raise ValueError(f"env var {password_env} is empty")
    client_class = imaplib.IMAP4_SSL if use_ssl else imaplib.IMAP4
    client = client_class(host, port)
    try:
        client.login(username, password)
        client.select(mailbox, readonly=True)
        status, data = client.search(None, search)
        if status != "OK":
            return []
        ids = (data[0] or b"").split()[-limit:]
        messages = []
        for msg_id in ids:
            status, fetched = client.fetch(msg_id, "(RFC822)")
            if status == "OK" and fetched and isinstance(fetched[0], tuple):
                messages.append(parse_message(fetched[0][1]))
        return messages
    finally:
        try:
            client.logout()
        except Exception:
            pass


# ------------------------------------------------------------ magic link

class MagicLinkAdapter:
    def __init__(self, request_url, email_field="email", scope_file=None,
                 extra_fields=None):
        self.request_url = request_url
        self.email_field = email_field
        self.extra_fields = dict(extra_fields or {})
        self.scope_file = scope_file
        self.session = Session()

    def request_link(self, address):
        check_scope(self.request_url, self.scope_file)
        data = {self.email_field: address, **self.extra_fields}
        result = self.session.request(self.request_url, data=data,
                                      scope_file=self.scope_file)
        if detect_captcha(result["body"]):
            return {"status": "manual_captcha",
                    "detail": "CAPTCHA on the magic-link form; stopping.",
                    "http_status": result["status"]}
        return {"status": "requested", "http_status": result["status"]}

    @staticmethod
    def extract_link(message, base_url, path_hint=""):
        """Pick the sign-in link out of a parsed message. Same host
        as the target only; a link to anywhere else is refused."""
        base_host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
        candidates = []
        for link in message.get("links", []):
            host = (urllib.parse.urlsplit(link).hostname or "").lower()
            if host != base_host:
                continue
            if path_hint and path_hint not in link:
                continue
            candidates.append(link)
        if not candidates:
            return None
        # Prefer links that look like sign-in/verify over footers.
        candidates.sort(key=lambda link: 0 if re.search(
            r"magic|sign|login|verify|auth|token", link, re.I) else 1)
        return candidates[0]

    def open_link(self, link):
        check_scope(link, self.scope_file)
        result = self.session.request(link, scope_file=self.scope_file)
        return {"status": "opened", "http_status": result["status"],
                "final_url": redact_oauth_url(result["url"]),
                "cookie_names": self.session.cookie_names(),
                "body_snippet": result["body"][:300]}

    def complete(self, address, message, path_hint=""):
        """message: a parsed message dict, or a callable returning one.
        A callable runs after the request, which is the order a real
        inbox poll needs."""
        requested = self.request_link(address)
        if requested["status"] != "requested":
            return requested
        if callable(message):
            message = message()
        link = self.extract_link(message, self.request_url, path_hint)
        if not link:
            return {"status": "no_link",
                    "detail": "no same-host sign-in link in the message"}
        opened = self.open_link(link)
        opened["requested"] = requested
        return opened


def _demo():
    print(json.dumps({
        "adapters": ["CustomFormAdapter", "OAuthConsentStop",
                     "MagicLinkAdapter", "parse_message",
                     "fetch_imap_messages"],
        "captcha": "manual stop, no solver",
    }, indent=2))


if __name__ == "__main__":
    _demo()
