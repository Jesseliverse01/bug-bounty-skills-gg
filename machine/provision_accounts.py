#!/usr/bin/env python3
"""Provision two lawful test accounts for an in-scope bug bounty hunt.

The tool creates attacker/victim accounts only when the operator confirms
the target is in scope and the program allows test accounts. Secrets live
in a mode-600 state directory outside the repo and are never printed.
Three signup shapes are supported: email plus password, magic-link-only,
and OAuth-only. The inbox can be read over IMAP with the password taken
from an environment variable only. OAuth stops cleanly at the provider
consent screen for the operator to approve once; the tool never approves
consent itself and never stores a provider password.
When security testing is allowed, a CAPTCHA barrier first gets a small,
rate-limited set of implementation-flaw probes from cbh-hunt-captcha-bypass.
No external solver is used. A sound CAPTCHA, phone, KYC, payment, and
terms barriers stop the run for a human.
"""
import argparse
import base64
import email as email_lib
import hashlib
import hmac
import imaplib
import json
import os
import re
import secrets
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path

ROLES = ("attacker", "victim")
AUTH_MODES = ("password", "magic_link", "oauth")
OAUTH_PROVIDERS = ("google", "github", "gitlab", "microsoft", "apple", "facebook", "discord", "sso", "oauth")
DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
    "10minutemail.com", "yopmail.com", "throwaway.email", "getnada.com",
}
BLOCKER_PATTERNS = {
    "captcha": r"captcha|recaptcha|hcaptcha|turnstile|are you human",
    "phone": r"phone number|mobile number|sms code|whatsapp code",
    "kyc": r"identity verification|verify your identity|passport|government id|kyc",
    "payment": r"card number|payment method|billing details|deposit required",
    "terms": r"automated accounts? (?:are )?prohibited|no automated signup|bots? (?:are )?prohibited",
}


class ProvisionError(Exception):
    pass


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
    finally:
        if tmp.exists():
            os.chmod(tmp, mode)
    os.replace(tmp, path)
    os.chmod(path, mode)


def write_json(path, data, mode=0o600):
    atomic_write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode)


def strong_password(length=28):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value) and any(c in "!@#$%^&*()-_=+" for c in value)):
            return value


def find_blockers(text):
    low = (text or "").lower()
    return [name for name, pattern in BLOCKER_PATTERNS.items() if re.search(pattern, low)]


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = {"action": attrs.get("action", ""), "method": attrs.get("method", "get").lower(), "fields": []}
            self.forms.append(self.current)
        elif tag == "input" and self.current is not None:
            if attrs.get("name"):
                self.current["fields"].append({
                    "name": attrs["name"], "type": attrs.get("type", "text").lower(),
                    "autocomplete": attrs.get("autocomplete", ""),
                })

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def detect_signup(html="", openapi=None, base_url=""):
    """Return signup candidates from HTML forms and/or an OpenAPI document."""
    candidates = []
    if html:
        parser = FormParser()
        parser.feed(html)
        for form in parser.forms:
            names = " ".join(f["name"].lower() for f in form["fields"])
            types = {f["type"] for f in form["fields"]}
            score = 0
            score += 3 if "password" in types else 0
            score += 2 if "email" in names or "email" in types else 0
            score += 2 if re.search(r"sign.?up|register|create.?account|join", form["action"], re.I) else 0
            score += 1 if re.search(r"name|username", names) else 0
            if score >= 4:
                candidates.append({
                    "source": "html", "method": form["method"].upper(),
                    "url": urllib.parse.urljoin(base_url, form["action"] or base_url),
                    "fields": form["fields"], "score": score,
                    "blockers": find_blockers(html),
                })
    if isinstance(openapi, dict):
        for path, operations in (openapi.get("paths") or {}).items():
            if not isinstance(operations, dict):
                continue
            for method, operation in operations.items():
                if method.lower() not in {"post", "put"} or not isinstance(operation, dict):
                    continue
                blob = json.dumps(operation).lower()
                if not re.search(r"sign.?up|register|create.?account", path + " " + blob):
                    continue
                fields = []
                schema = (((operation.get("requestBody") or {}).get("content") or {})
                          .get("application/json") or {}).get("schema") or {}
                for name in (schema.get("properties") or {}):
                    fields.append({"name": name, "type": "password" if "password" in name.lower() else "text"})
                candidates.append({
                    "source": "openapi", "method": method.upper(),
                    "url": urllib.parse.urljoin(base_url, path), "fields": fields,
                    "score": 5, "blockers": find_blockers(blob),
                })
    return sorted(candidates, key=lambda item: -item["score"])


def detect_auth_modes(html="", base_url=""):
    """Classify a signup page: password form, magic-link form, OAuth links."""
    modes = []
    if not html:
        return modes
    parser = FormParser()
    parser.feed(html)
    for form in parser.forms:
        names = " ".join(f["name"].lower() for f in form["fields"])
        types = {f["type"] for f in form["fields"]}
        action = form["action"] or ""
        has_email = "email" in names or "email" in types
        if "password" in types and has_email:
            modes.append({"mode": "password", "url": urllib.parse.urljoin(base_url, action or base_url)})
        elif has_email and re.search(r"magic|passwordless|sign.?in|login|auth", action + " " + html[:0], re.I):
            modes.append({"mode": "magic_link", "url": urllib.parse.urljoin(base_url, action or base_url)})
        elif has_email and re.search(r"magic link|email me a link|passwordless|sign-in link", html, re.I):
            modes.append({"mode": "magic_link", "url": urllib.parse.urljoin(base_url, action or base_url)})
    for href in re.findall(r'href=["\']([^"\']+)["\']', html, re.I):
        low = href.lower()
        if re.search(r"/oauth|/auth/|openid|authorize", low) and any(p in low for p in OAUTH_PROVIDERS):
            modes.append({"mode": "oauth", "url": urllib.parse.urljoin(base_url, href)})
    seen, unique = set(), []
    for item in modes:
        key = (item["mode"], item["url"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def validate_config(config):
    errors = []
    if not config.get("base_url"):
        errors.append("base_url is required")
    if config.get("program_allows_test_accounts") is not True:
        errors.append("program_allows_test_accounts must be true")
    if int(config.get("max_accounts", 2)) > 2:
        errors.append("max_accounts is capped at 2")
    aliases = config.get("email_aliases") or {}
    template = config.get("email_alias_template") or ""
    for role in ROLES:
        email = aliases.get(role) or (template.format(role=role) if "{role}" in template else "")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email or ""):
            errors.append(f"controlled email alias required for {role}")
        elif email.rsplit("@", 1)[1].lower() in DISPOSABLE_DOMAINS:
            errors.append(f"disposable email domain refused for {role}")
    captcha = config.get("captcha") or {}
    if not isinstance(captcha, dict):
        errors.append("captcha config must be an object")
        captcha = {}
    if int(captcha.get("max_attempts_per_role", 8)) > 12:
        errors.append("captcha max_attempts_per_role is capped at 12")
    if "solved_token" in captcha:
        errors.append("captcha solved token must come from an environment variable, not config")
    auth_mode = config.get("auth_mode", "password")
    if auth_mode not in AUTH_MODES:
        errors.append(f"auth_mode must be one of {', '.join(AUTH_MODES)}")
    inbox = config.get("inbox") or {}
    if not isinstance(inbox, dict):
        errors.append("inbox config must be an object")
        inbox = {}
    inbox_type = inbox.get("type", "manual")
    if inbox_type not in ("manual", "local_dir", "imap"):
        errors.append("inbox type must be manual, local_dir, or imap")
    if "password" in inbox:
        errors.append("inbox password must come from an environment variable (password_env), not config")
    if inbox_type == "imap":
        if not inbox.get("host"):
            errors.append("imap inbox host is required")
        if not inbox.get("username"):
            errors.append("imap inbox username is required")
        password_env = inbox.get("password_env", "GG_INBOX_PASSWORD")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", password_env or ""):
            errors.append("imap password_env must name an environment variable")
    if inbox_type == "local_dir" and not inbox.get("path"):
        errors.append("local_dir inbox path is required")
    oauth = config.get("oauth") or {}
    if not isinstance(oauth, dict):
        errors.append("oauth config must be an object")
        oauth = {}
    for secret_key in ("password", "provider_password", "client_secret"):
        if secret_key in oauth:
            errors.append(f"oauth {secret_key} must never be stored in config")
    if auth_mode == "oauth":
        authorize_url = oauth.get("authorize_url") or (config.get("endpoints") or {}).get("oauth_authorize")
        if not authorize_url:
            errors.append("oauth authorize_url is required for oauth auth_mode")
        else:
            parsed = urllib.parse.urlparse(
                urllib.parse.urljoin((config.get("base_url") or "") + "/", authorize_url))
            if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                errors.append("oauth authorize_url must be https (plain http only for a local lab)")
    state_dir = Path(config.get("state_dir") or "~/workspace/hunt-machine/accounts").expanduser()
    if "bug-bounty-skills-reset" in state_dir.parts:
        errors.append("state_dir must stay outside the repo")
    if errors:
        raise ProvisionError("; ".join(errors))
    config["_state_dir"] = str(state_dir)
    return config


def role_email(config, role):
    aliases = config.get("email_aliases") or {}
    if aliases.get(role):
        return aliases[role]
    return config["email_alias_template"].format(role=role)


class Client:
    def __init__(self, timeout=20):
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.timeout = timeout

    def request(self, method, url, payload=None, form=False, headers=None):
        result = self.request_full(method, url, payload, form=form, headers=headers)
        return result["status"], result["body"], result["headers"]

    def request_full(self, method, url, payload=None, form=False, headers=None):
        data = None
        request_headers = {"User-Agent": "gg-test-account-provisioner/1.0"}
        if payload is not None:
            if form:
                data = urllib.parse.urlencode(payload).encode()
                request_headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(payload).encode()
                request_headers["Content-Type"] = "application/json"
        request_headers.update(headers or {})
        request = urllib.request.Request(url, data=data, method=method.upper(), headers=request_headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8", "replace")
                return {"status": response.status, "body": body,
                        "headers": dict(response.headers), "url": response.geturl()}
        except urllib.error.HTTPError as exc:
            return {"status": exc.code, "body": exc.read().decode("utf-8", "replace"),
                    "headers": dict(exc.headers or {}), "url": exc.geturl() or url}

    def load_storage_state(self, state):
        """Load cookies from a Playwright storageState dict into the jar."""
        from http.cookiejar import Cookie
        for item in (state or {}).get("cookies") or []:
            if not item.get("name"):
                continue
            expires = item.get("expires")
            cookie = Cookie(
                version=0, name=item["name"], value=item.get("value", ""),
                port=None, port_specified=False,
                domain=item.get("domain", ""), domain_specified=bool(item.get("domain")),
                domain_initial_dot=str(item.get("domain", "")).startswith("."),
                path=item.get("path") or "/", path_specified=True,
                secure=bool(item.get("secure")),
                expires=int(expires) if expires and expires > 0 else None,
                discard=False, comment=None, comment_url=None, rest={},
            )
            self.jar.set_cookie(cookie)

    def storage_state(self, base_url):
        origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(base_url))
        cookies = []
        for cookie in self.jar:
            cookies.append({
                "name": cookie.name, "value": cookie.value, "domain": cookie.domain,
                "path": cookie.path or "/", "expires": cookie.expires or -1,
                "httpOnly": bool(cookie.has_nonstandard_attr("HttpOnly")),
                "secure": bool(cookie.secure), "sameSite": "Lax",
            })
        return {"cookies": cookies, "origins": [{"origin": origin, "localStorage": []}]}


def endpoint(config, name, default):
    value = (config.get("endpoints") or {}).get(name) or default
    return urllib.parse.urljoin(config["base_url"].rstrip("/") + "/", value.lstrip("/"))


def payload_for(config, role, email, password):
    fields = config.get("fields") or {}
    values = {
        fields.get("email", "email"): email,
        fields.get("password", "password"): password,
        fields.get("name", "name"): f"GG {role.title()} Test",
        fields.get("username", "username"): f"gg_{role}_test",
    }
    include = config.get("signup_fields")
    if include:
        return {key: value for key, value in values.items() if key in include}
    return {fields.get("email", "email"): email, fields.get("password", "password"): password}


def extract_verification(text, base_url=""):
    # Newest message wins: inbox text is oldest first, and an old link or
    # code is usually already spent.
    urls = re.findall(r"https?://[^\s\"'<>]+", text or "")
    for url in reversed(urls):
        if re.search(r"verif|confirm|activate", url, re.I):
            return {"url": url.rstrip(").,")}
    matches = re.findall(r"(?:code|token)[:\s]+([A-Za-z0-9_-]{6,128})", text or "", re.I)
    if matches:
        return {"token": matches[-1]}
    return {}


def read_local_inbox(directory, email):
    found = []
    for path in sorted(Path(directory).expanduser().glob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            if email.lower() in text.lower():
                found.append(text)
    return "\n".join(found)


def _message_text(raw):
    """Plain text of one RFC822 message, headers kept for matching."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    try:
        message = email_lib.message_from_string(text)
    except Exception:
        return text
    parts = [f"{key}: {value}" for key, value in message.items()]
    for part in message.walk():
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if payload:
            parts.append(payload.decode(part.get_content_charset() or "utf-8", "replace"))
        elif isinstance(part.get_payload(), str):
            parts.append(part.get_payload())
    return "\n".join(parts) if len(parts) > len(message.items()) else text


def read_imap_inbox(inbox, email):
    """Read recent mail for one alias over IMAP. Password from env only.

    ``ssl`` defaults to true. Plain IMAP is there for a local lab fixture
    on 127.0.0.1; a real mailbox should stay on TLS.
    """
    password_env = inbox.get("password_env", "GG_INBOX_PASSWORD")
    password = os.environ.get(password_env)
    if not password:
        raise ProvisionError(f"IMAP password env {password_env} is not set")
    use_ssl = inbox.get("ssl", True)
    port = int(inbox.get("port", 993 if use_ssl else 143))
    timeout = float(inbox.get("timeout_seconds", 20))
    if use_ssl:
        client = imaplib.IMAP4_SSL(inbox["host"], port, timeout=timeout)
    else:
        client = imaplib.IMAP4(inbox["host"], port, timeout=timeout)
    try:
        client.login(inbox["username"], password)
        client.select(inbox.get("mailbox", "INBOX"), readonly=True)
        status, data = client.search(None, "TO", f'"{email}"')
        if status != "OK" or not data or not data[0]:
            return ""
        chunks = []
        for message_id in data[0].split()[-10:]:
            status, fetched = client.fetch(message_id, "(RFC822)")
            if status == "OK":
                for part in fetched:
                    if isinstance(part, tuple):
                        chunks.append(_message_text(part[1]))
        return "\n".join(chunks)
    except imaplib.IMAP4.error as exc:
        raise ProvisionError(f"IMAP read failed: {exc}") from exc
    finally:
        try:
            client.logout()
        except Exception:
            pass


def inbox_text(config, email):
    inbox = config.get("inbox") or {}
    kind = inbox.get("type", "manual")
    if kind == "local_dir":
        return read_local_inbox(inbox["path"], email)
    if kind == "imap":
        return read_imap_inbox(inbox, email)
    return ""


def extract_magic_link(text, base_url=""):
    """First sign-in link in a message. The token stays out of results."""
    urls = [url.rstrip(").,") for url in re.findall(r"https?://[^\s\"'<>]+", text or "")]
    for pattern in (r"magic", r"sign.?in|login|auth", r"token|verify|confirm"):
        for url in reversed(urls):
            if re.search(pattern, url, re.I):
                return url
    return urls[-1] if urls else ""


def verification_from_inbox(config, email):
    return extract_verification(inbox_text(config, email), config["base_url"])


def check_scope_url(config, url):
    scope_file = config.get("scope_file")
    if not scope_file:
        raise ProvisionError("scope_file is required")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import scopeguard
    scope = scopeguard.Scope.from_file(scope_file) if hasattr(scopeguard.Scope, "from_file") else None
    if scope is None:
        lines = Path(scope_file).expanduser().read_text(encoding="utf-8").splitlines()
        scope = scopeguard.Scope([scopeguard.parse_scope_entry(line) for line in lines if line.strip() and not line.strip().startswith("#")])
    decision = scopeguard.check_target(url, scope)
    allowed = getattr(decision, "allowed", None)
    if allowed is None and isinstance(decision, tuple):
        allowed = decision[0]
    if not allowed:
        raise ProvisionError("target URL is outside the scope file")


def check_scope(config):
    check_scope_url(config, config["base_url"])


CAPTCHA_FIELD_RE = re.compile(r"captcha|recaptcha|hcaptcha|turnstile", re.I)


def captcha_settings(config):
    settings = dict(config.get("captcha") or {})
    settings.setdefault("enabled", True)
    settings.setdefault("max_attempts_per_role", 8)
    settings.setdefault("solved_token_env", "GG_CAPTCHA_TOKEN")
    settings.setdefault("solved_token_context", "signup")
    return settings


def captcha_probes_allowed(config):
    settings = captcha_settings(config)
    return bool(settings.get("enabled")) and config.get("program_allows_security_testing") is True


def captcha_preflight(config):
    """Detect an advertised CAPTCHA and its field without solving anything."""
    settings = captcha_settings(config)
    field = settings.get("field") or (config.get("fields") or {}).get("captcha")
    present = settings.get("present")
    page = endpoint(config, "signup_page", (config.get("endpoints") or {}).get("signup", "/signup"))
    try:
        status, body, _ = Client().request("GET", page)
    except (OSError, ValueError):
        status, body = 0, ""
    if status < 400 and body:
        parser = FormParser()
        parser.feed(body)
        for form in parser.forms:
            for item in form["fields"]:
                if CAPTCHA_FIELD_RE.search(item["name"]):
                    field = field or item["name"]
                    present = True
        if "captcha" in find_blockers(body):
            present = True
    return {"present": bool(present), "field": field or "g-recaptcha-response", "page": page}


def _captcha_attempt(state, role, pattern, url, status, accepted):
    state["attempts"].append({
        "role": role,
        "pattern": pattern,
        "endpoint": urllib.parse.urlparse(url).path or "/",
        "status": status,
        "accepted": bool(accepted),
    })


def _captcha_finding(state, pattern):
    if pattern not in state["patterns"]:
        state["patterns"].append(pattern)


def signup_with_captcha_probes(client, config, role, email, password, state, delay):
    """Create one account, probing only broken CAPTCHA implementations.

    Returns (status, body, winning_variant). A winning variant is a dict
    with pattern/field/value/endpoint, or None for a normal signup. The
    solved-token value, when supplied through the environment, is used
    in memory only and never recorded.
    """
    settings = captcha_settings(config)
    signup_url = endpoint(config, "signup", "/signup")
    base_payload = payload_for(config, role, email, password)
    form = bool(config.get("signup_form"))
    max_attempts = max(1, min(12, int(settings.get("max_attempts_per_role", 8))))
    attempts = 0

    def attempt(pattern, url, payload):
        nonlocal attempts
        if attempts:
            time.sleep(delay)
        attempts += 1
        status, body, _ = client.request("POST", url, payload, form=form)
        accepted = 200 <= status < 300
        _captcha_attempt(state, role, pattern, url, status, accepted)
        return status, body, accepted

    status, body, accepted = attempt("omit_field", signup_url, dict(base_payload))
    if accepted or status == 409:
        if accepted and state["present_initial"] and captcha_probes_allowed(config):
            _captcha_finding(state, "omit_field_client_side_only")
            return status, body, {"pattern": "omit_field_client_side_only", "endpoint": signup_url}
        return status, body, None

    blockers = find_blockers(body)
    non_captcha = [name for name in blockers if name != "captcha"]
    if non_captcha:
        raise ProvisionError(f"signup stopped at barrier for {role}: {', '.join(non_captcha)}")
    if not captcha_probes_allowed(config):
        if "captcha" in blockers or state["present_initial"]:
            raise ProvisionError(f"signup stopped at barrier for {role}: captcha")
        return status, body, None
    if "captcha" not in blockers and not state["present_initial"]:
        return status, body, None

    field = state["field"]
    variants = [
        ("empty_value", ""),
        ("null_value", None),
        ("zero_value", 0),
        ("null_string", "null"),
        ("undefined_string", "undefined"),
    ]
    for pattern, value in variants:
        if attempts >= max_attempts:
            break
        payload = dict(base_payload)
        payload[field] = value
        status, body, accepted = attempt(pattern, signup_url, payload)
        if accepted:
            _captcha_finding(state, pattern)
            return status, body, {"pattern": pattern, "field": field, "value": value, "endpoint": signup_url}
        non_captcha = [name for name in find_blockers(body) if name != "captcha"]
        if non_captcha:
            raise ProvisionError(f"signup stopped at barrier for {role}: {', '.join(non_captcha)}")

    alternate = (config.get("endpoints") or {}).get("alternate_signup")
    if alternate and attempts < max_attempts:
        alternate_url = endpoint(config, "alternate_signup", alternate)
        check_scope_url(config, alternate_url)
        status, body, accepted = attempt("alternate_endpoint_no_captcha", alternate_url, dict(base_payload))
        if accepted:
            _captcha_finding(state, "alternate_endpoint_no_captcha")
            return status, body, {"pattern": "alternate_endpoint_no_captcha", "endpoint": alternate_url}

    token = os.environ.get(settings.get("solved_token_env") or "")
    if token and attempts < max_attempts:
        payload = dict(base_payload)
        payload[field] = token
        pattern = ("cross_endpoint_token" if settings.get("solved_token_context") == "other_endpoint"
                   else "solved_token")
        status, body, accepted = attempt(pattern, signup_url, payload)
        if accepted:
            if pattern == "cross_endpoint_token":
                _captcha_finding(state, "cross_endpoint_token_binding")
            elif role in state["solved_token_roles"]:
                _captcha_finding(state, "token_replay")
            elif state["solved_token_roles"]:
                _captcha_finding(state, "token_replay")
            state["solved_token_roles"].append(role)
            return status, body, {"pattern": pattern, "field": field, "value": token, "endpoint": signup_url}

    raise ProvisionError(f"signup stopped at barrier for {role}: captcha")


def _state_dir(config):
    state_dir = Path(config["_state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    return state_dir


def _save_session(config, role, client):
    session_path = _state_dir(config) / f"{role}-storage-state.json"
    write_json(session_path, client.storage_state(config["base_url"]))
    return session_path


def _load_credentials(config):
    path = _state_dir(config) / "credentials.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _record_credential(config, role, entry):
    credentials = _load_credentials(config)
    credentials[role] = entry
    write_json(_state_dir(config) / "credentials.json", credentials)


def _same_host(url_a, url_b):
    return urllib.parse.urlparse(url_a).netloc == urllib.parse.urlparse(url_b).netloc


def provision_magic_link_role(config, role, manual_link=None):
    """Request a sign-in link, read the inbox, open the link, save session."""
    email = role_email(config, role)
    delay = max(0.1, float(config.get("rate_limit_seconds", 2)))
    client = Client()
    request_url = endpoint(config, "magic_link", "/auth/magic-link")
    check_scope_url(config, request_url)
    fields = config.get("fields") or {}
    status, body, _ = client.request(
        "POST", request_url, {fields.get("email", "email"): email},
        form=bool(config.get("magic_link_form")))
    blockers = find_blockers(body)
    if blockers:
        raise ProvisionError(f"magic-link request stopped at barrier for {role}: {', '.join(blockers)}")
    if status >= 400:
        raise ProvisionError(f"magic-link request failed for {role}: HTTP {status}")
    link = extract_magic_link(manual_link or "", config["base_url"]) if manual_link else ""
    if not link:
        for _ in range(int(config.get("inbox_wait_attempts", 3))):
            link = extract_magic_link(inbox_text(config, email), config["base_url"])
            if link:
                break
            time.sleep(min(delay, 5))
    if not link:
        raise ProvisionError(
            f"no magic link found in inbox for {role}; check the inbox config or pass the link manually")
    if not _same_host(link, config["base_url"]):
        check_scope_url(config, link)
    opened = client.request_full("GET", link)
    if opened["status"] >= 400:
        raise ProvisionError(f"magic link open failed for {role}: HTTP {opened['status']}")
    if not check_session(client, config):
        raise ProvisionError(f"session check failed for {role} after opening the magic link")
    _record_credential(config, role, {"email": email, "auth_mode": "magic_link"})
    session_path = _save_session(config, role, client)
    return {"email": email, "auth_mode": "magic_link",
            "session_file": str(session_path), "session_alive": True, "verified": True}


CONSENT_RE = re.compile(
    r"consent|authorize|allow access|approve|sign in to continue|log in to continue|"
    r"choose an account|wants access to your", re.I)


def oauth_authorize_url(config):
    oauth = config.get("oauth") or {}
    value = oauth.get("authorize_url") or (config.get("endpoints") or {}).get("oauth_authorize")
    return urllib.parse.urljoin(config["base_url"].rstrip("/") + "/", value)


def _oauth_pending(config, role, email, authorize_url, final_url):
    pending_path = _state_dir(config) / f"{role}-oauth-pending.json"
    write_json(pending_path, {
        "role": role, "email": email, "status": "awaiting_consent",
        "provider": (config.get("oauth") or {}).get("provider_name", "oauth"),
        "authorize_url": authorize_url,
        "consent_url_host": urllib.parse.urlparse(final_url).netloc,
    })
    return {
        "email": email, "auth_mode": "oauth", "status": "awaiting_consent",
        "session_alive": False, "pending_file": str(pending_path),
        "authorize_url": authorize_url,
        "next_step": (
            f"Open authorize_url in a browser, sign in to the provider as {email} "
            "and approve consent once. Then export the browser storageState for "
            f"the target and run: oauth-complete --role {role} "
            "--storage-state-file <exported-file>. The provider password is "
            "never asked for or stored."),
    }


def _oauth_try_authorize(config, role, client):
    """Follow the authorize redirect chain with whatever cookies we hold.

    Returns a result dict when a live session lands, or the final response
    when the chain stops at a provider login or consent screen. The tool
    never submits the consent form itself.
    """
    authorize_url = oauth_authorize_url(config)
    final = client.request_full("GET", authorize_url)
    if final["status"] < 400 and check_session(client, config):
        email = role_email(config, role)
        _record_credential(config, role, {"email": email, "auth_mode": "oauth"})
        session_path = _save_session(config, role, client)
        pending = _state_dir(config) / f"{role}-oauth-pending.json"
        if pending.exists():
            pending.unlink()
        return {"email": email, "auth_mode": "oauth", "status": "provisioned",
                "session_file": str(session_path), "session_alive": True, "verified": True}
    return final


def provision_oauth_role(config, role):
    """OAuth-only signup. Stops cleanly at consent for one human approval."""
    email = role_email(config, role)
    client = Client()
    existing = _state_dir(config) / f"{role}-storage-state.json"
    if existing.exists():
        client.load_storage_state(json.loads(existing.read_text(encoding="utf-8")))
    outcome = _oauth_try_authorize(config, role, client)
    if isinstance(outcome, dict) and outcome.get("status") == "provisioned":
        return outcome
    if outcome["status"] >= 400 and not CONSENT_RE.search(outcome["body"]):
        raise ProvisionError(f"oauth authorize failed for {role}: HTTP {outcome['status']}")
    return _oauth_pending(config, role, email, oauth_authorize_url(config), outcome["url"])


def oauth_complete(config, role, storage_state_file):
    """Save a session after the operator approved consent in a browser.

    The exported storageState is validated against the authenticated
    endpoint before anything is written to the state directory.
    """
    validate_config(config)
    check_scope(config)
    state = json.loads(Path(storage_state_file).expanduser().read_text(encoding="utf-8"))
    client = Client()
    client.load_storage_state(state)
    if not check_session(client, config):
        raise ProvisionError(
            f"exported storageState for {role} has no live session; "
            "approve consent in the browser first, then export again")
    email = role_email(config, role)
    _record_credential(config, role, {"email": email, "auth_mode": "oauth"})
    session_path = _save_session(config, role, client)
    pending = _state_dir(config) / f"{role}-oauth-pending.json"
    if pending.exists():
        pending.unlink()
    return {"roles": {role: {"email": email, "auth_mode": "oauth", "status": "provisioned",
                             "session_file": str(session_path), "session_alive": True}},
            "secrets_printed": False}


def provision(config, manual_verification=None):
    validate_config(config)
    check_scope(config)
    state_dir = Path(config["_state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    delay = max(0.1, float(config.get("rate_limit_seconds", 2)))
    auth_mode = config.get("auth_mode", "password")
    if auth_mode in ("magic_link", "oauth"):
        result = {"roles": {}, "secrets_printed": False, "auth_mode": auth_mode}
        for index, role in enumerate(ROLES):
            if index:
                time.sleep(delay)
            if auth_mode == "magic_link":
                manual = (manual_verification or {}).get(role)
                result["roles"][role] = provision_magic_link_role(config, role, manual)
            else:
                result["roles"][role] = provision_oauth_role(config, role)
        pending = [r for r in ROLES if result["roles"][r].get("status") == "awaiting_consent"]
        result["status"] = "awaiting_consent" if pending else "provisioned"
        return result
    preflight = captcha_preflight(config)
    captcha_state = {
        "present_initial": preflight["present"],
        "field": preflight["field"],
        "attempts": [],
        "patterns": [],
        "solved_token_roles": [],
    }
    result = {"roles": {}, "secrets_printed": False}
    credentials_path = state_dir / "credentials.json"
    credentials = {}
    if credentials_path.exists():
        credentials = json.loads(credentials_path.read_text(encoding="utf-8"))

    for index, role in enumerate(ROLES):
        if index:
            time.sleep(delay)
        email = role_email(config, role)
        password = credentials.get(role, {}).get("password") or strong_password()
        client = Client()
        status, body, winning = signup_with_captcha_probes(
            client, config, role, email, password, captcha_state, delay)
        blockers = [name for name in find_blockers(body) if name != "captcha"]
        if blockers:
            raise ProvisionError(f"signup stopped at barrier for {role}: {', '.join(blockers)}")
        if status >= 400 and status != 409:
            raise ProvisionError(f"signup failed for {role}: HTTP {status}")

        verification = {}
        if manual_verification and manual_verification.get(role):
            verification = extract_verification(manual_verification[role], config["base_url"])
            if not verification and re.fullmatch(r"[A-Za-z0-9_-]{6,128}", manual_verification[role]):
                verification = {"token": manual_verification[role]}
        if not verification:
            for _ in range(int(config.get("inbox_wait_attempts", 3))):
                verification = verification_from_inbox(config, email)
                if verification:
                    break
                time.sleep(min(delay, 5))
        if verification.get("url"):
            client.request("GET", verification["url"])
        elif verification.get("token"):
            client.request("POST", endpoint(config, "verify", "/verify"),
                           {"email": email, "token": verification["token"]})

        login_payload = payload_for(config, role, email, password)
        if winning and winning.get("field"):
            login_payload[winning["field"]] = winning.get("value")
        status, body, _ = client.request("POST", endpoint(config, "login", "/login"),
                                         login_payload,
                                         form=bool(config.get("login_form")))
        blockers = find_blockers(body)
        if blockers:
            raise ProvisionError(f"login stopped at barrier for {role}: {', '.join(blockers)}")
        if status >= 400:
            raise ProvisionError(f"login failed for {role}: HTTP {status}; verification may still be pending")
        alive = check_session(client, config)
        if not alive:
            raise ProvisionError(f"session check failed for {role}")

        credentials[role] = {"email": email, "password": password}
        write_json(credentials_path, credentials)
        session_path = state_dir / f"{role}-storage-state.json"
        write_json(session_path, client.storage_state(config["base_url"]))
        result["roles"][role] = {
            "email": email, "session_file": str(session_path), "session_alive": True,
            "verified": bool(verification),
        }

    if captcha_probes_allowed(config) and not captcha_state["present_initial"]:
        # CAPTCHA appearing only after the two lawful signups is the
        # threshold-after-N pattern: the first requests had no gate.
        if captcha_preflight(config)["present"]:
            _captcha_finding(captcha_state, "threshold_after_n")
    if captcha_state["patterns"] or captcha_state["present_initial"]:
        finding = {
            "patterns": captcha_state["patterns"],
            "attempts": captcha_state["attempts"],
            "evidence_redacted": True,
            "severity_candidate": (
                "Medium standalone; High if CAPTCHA is the only gate on "
                "login, registration, or payment. Defer to program triage."
                if captcha_state["patterns"] else None),
        }
        result["captcha_finding"] = finding
        if captcha_state["patterns"]:
            evidence_path = state_dir / "captcha-finding.json"
            write_json(evidence_path, finding)
            result["captcha_finding"]["evidence_file"] = str(evidence_path)
    return result


def check_session(client, config):
    status, body, _ = client.request("GET", endpoint(config, "me", "/me"))
    if status in {401, 403}:
        return False
    if status >= 400:
        return False
    return not re.search(r"login|sign in", body, re.I) or bool(re.search(r"email|user|account|role", body, re.I))


def refresh_sessions(config):
    validate_config(config)
    check_scope(config)
    state_dir = Path(config["_state_dir"])
    auth_mode = config.get("auth_mode", "password")
    if auth_mode == "magic_link":
        result = {"roles": {}, "secrets_printed": False, "auth_mode": auth_mode, "status": "provisioned"}
        for role in ROLES:
            result["roles"][role] = provision_magic_link_role(config, role)
        return result
    if auth_mode == "oauth":
        result = {"roles": {}, "secrets_printed": False, "auth_mode": auth_mode}
        for role in ROLES:
            client = Client()
            session_path = state_dir / f"{role}-storage-state.json"
            if session_path.exists():
                client.load_storage_state(json.loads(session_path.read_text(encoding="utf-8")))
            if check_session(client, config):
                _save_session(config, role, client)
                result["roles"][role] = {"auth_mode": "oauth", "status": "provisioned",
                                         "session_file": str(session_path), "session_alive": True}
                continue
            # App session expired. Consent was granted once, so the
            # provider usually redirects straight back. If a consent or
            # login screen shows up instead, stop cleanly for the human.
            outcome = _oauth_try_authorize(config, role, client)
            if isinstance(outcome, dict) and outcome.get("status") == "provisioned":
                result["roles"][role] = outcome
            else:
                result["roles"][role] = _oauth_pending(
                    config, role, role_email(config, role),
                    oauth_authorize_url(config), outcome["url"])
        pending = [r for r in ROLES if result["roles"][r].get("status") == "awaiting_consent"]
        result["status"] = "awaiting_consent" if pending else "provisioned"
        return result
    credentials = json.loads((state_dir / "credentials.json").read_text(encoding="utf-8"))
    result = {"roles": {}, "secrets_printed": False}
    for role in ROLES:
        client = Client()
        email = credentials[role]["email"]
        password = credentials[role]["password"]
        status, body, _ = client.request("POST", endpoint(config, "login", "/login"),
                                         payload_for(config, role, email, password),
                                         form=bool(config.get("login_form")))
        if status >= 400 or find_blockers(body):
            raise ProvisionError(f"refresh failed for {role}: HTTP {status}")
        session_path = state_dir / f"{role}-storage-state.json"
        write_json(session_path, client.storage_state(config["base_url"]))
        result["roles"][role] = {"session_file": str(session_path), "session_alive": check_session(client, config)}
    return result


# --- Wallet helpers: pure stdlib, local keys only, no funds or transactions. ---
def keccak256(data=b""):
    rate = 136
    state = [0] * 25
    suffix = bytearray(data)
    suffix.append(0x01)
    suffix.extend(b"\x00" * ((rate - len(suffix) % rate) % rate))
    suffix[-1] |= 0x80
    rounds = [0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
    rotations = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
    mask = (1 << 64) - 1
    def rol(value, shift):
        return ((value << shift) | (value >> (64 - shift))) & mask if shift else value
    for offset in range(0, len(suffix), rate):
        block = suffix[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for rc in rounds:
            c = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
            d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x+5*y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5*((2*x + 3*y) % 5)] = rol(state[x+5*y], rotations[x+5*y])
            for x in range(5):
                for y in range(5):
                    state[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]) & mask
            state[0] ^= rc
    out = b""
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        break
    return out[:32]


P_FIELD = 2**256 - 2**32 - 977
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_POINT = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
           0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _inv(value, modulus):
    return pow(value % modulus, -1, modulus)

def _ec_add(p, q):
    if p is None: return q
    if q is None: return p
    x1, y1 = p; x2, y2 = q
    if x1 == x2 and (y1 + y2) % P_FIELD == 0: return None
    slope = ((3*x1*x1) * _inv(2*y1, P_FIELD) if p == q else (y2-y1) * _inv(x2-x1, P_FIELD)) % P_FIELD
    x3 = (slope*slope - x1 - x2) % P_FIELD
    return x3, (slope*(x1-x3) - y1) % P_FIELD

def _ec_mul(scalar, point=G_POINT):
    result = None
    addend = point
    while scalar:
        if scalar & 1: result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        scalar >>= 1
    return result

def evm_address(private_key):
    x, y = _ec_mul(private_key)
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()

def evm_sign_message(private_key, message):
    data = message.encode() if isinstance(message, str) else message
    digest = keccak256(b"\x19Ethereum Signed Message:\n" + str(len(data)).encode() + data)
    z = int.from_bytes(digest, "big")
    counter = 0
    while True:
        k = int.from_bytes(hmac.new(private_key.to_bytes(32, "big"), digest + bytes([counter]), hashlib.sha256).digest(), "big") % N_ORDER
        counter += 1
        if not k: continue
        x, y = _ec_mul(k)
        r = x % N_ORDER
        if not r: continue
        s = (_inv(k, N_ORDER) * (z + r * private_key)) % N_ORDER
        recovery = (y & 1) | (2 if x >= N_ORDER else 0)
        if s > N_ORDER // 2:
            s = N_ORDER - s
            recovery ^= 1
        return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([27 + recovery]).hex()

def evm_recover_message(message, signature):
    raw = bytes.fromhex(signature[2:] if signature.startswith("0x") else signature)
    r, s, v = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64] - 27
    data = message.encode() if isinstance(message, str) else message
    z = int.from_bytes(keccak256(b"\x19Ethereum Signed Message:\n" + str(len(data)).encode() + data), "big")
    x = r + (v // 2) * N_ORDER
    y = pow((pow(x, 3, P_FIELD) + 7) % P_FIELD, (P_FIELD + 1) // 4, P_FIELD)
    if (y & 1) != (v & 1): y = P_FIELD - y
    point = _ec_mul(_inv(r, N_ORDER), _ec_add(_ec_mul(s, (x, y)), _ec_mul((-z) % N_ORDER)))
    return evm_address_from_point(point)

def evm_address_from_point(point):
    x, y = point
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()


ED_Q = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * _inv(121666, ED_Q)) % ED_Q
ED_I = pow(2, (ED_Q - 1) // 4, ED_Q)

def _ed_xrecover(y):
    xx = (y*y - 1) * _inv(ED_D*y*y + 1, ED_Q) % ED_Q
    x = pow(xx, (ED_Q + 3) // 8, ED_Q)
    if (x*x - xx) % ED_Q: x = x * ED_I % ED_Q
    if x & 1: x = ED_Q - x
    return x

ED_BY = 4 * _inv(5, ED_Q) % ED_Q
ED_B = (_ed_xrecover(ED_BY), ED_BY)

def _ed_add(p, q):
    x1, y1 = p; x2, y2 = q
    denom = _inv(1 + ED_D*x1*x2*y1*y2, ED_Q)
    denom2 = _inv(1 - ED_D*x1*x2*y1*y2, ED_Q)
    return ((x1*y2 + x2*y1) * denom % ED_Q, (y1*y2 + x1*x2) * denom2 % ED_Q)

def _ed_mul(scalar, point=ED_B):
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1: result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result

def _ed_encode(point):
    x, y = point
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))

def _ed_decode(data):
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _ed_xrecover(y)
    if (x & 1) != (data[31] >> 7): x = ED_Q - x
    return x, y

def _ed_secret(seed):
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]

def ed25519_public(seed):
    scalar, _ = _ed_secret(seed)
    return _ed_encode(_ed_mul(scalar))

def ed25519_sign(seed, message):
    scalar, prefix = _ed_secret(seed)
    public = _ed_encode(_ed_mul(scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ED_L
    encoded_r = _ed_encode(_ed_mul(r))
    k = int.from_bytes(hashlib.sha512(encoded_r + public + message).digest(), "little") % ED_L
    s = (r + k * scalar) % ED_L
    return encoded_r + s.to_bytes(32, "little")

def ed25519_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64: return False
    encoded_r, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= ED_L: return False
    k = int.from_bytes(hashlib.sha512(encoded_r + public + message).digest(), "little") % ED_L
    return _ed_mul(s) == _ed_add(_ed_decode(encoded_r), _ed_mul(k, _ed_decode(public)))

def base58_encode(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = alphabet[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def provision_wallets(config):
    validate_config(config)
    state_dir = Path(config["_state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    path = state_dir / "wallets.json"
    wallets = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    result = {"roles": {}, "secrets_printed": False, "funds_moved": False}
    for role in ROLES:
        wallet = wallets.get(role) or {}
        if not wallet.get("evm_private_key"):
            wallet["evm_private_key"] = "0x" + secrets.token_hex(32)
        if not wallet.get("solana_seed"):
            wallet["solana_seed"] = base64.b64encode(secrets.token_bytes(32)).decode()
        evm_key = int(wallet["evm_private_key"], 16)
        solana_seed = base64.b64decode(wallet["solana_seed"])
        wallet["evm_address"] = evm_address(evm_key)
        wallet["solana_address"] = base58_encode(ed25519_public(solana_seed))
        wallets[role] = wallet
        result["roles"][role] = {
            "evm_address": wallet["evm_address"],
            "solana_address": wallet["solana_address"],
            "wallet_file": str(path),
        }
    write_json(path, wallets)
    return result


def sign_wallet_message(config, role, chain, message):
    validate_config(config)
    path = Path(config["_state_dir"]) / "wallets.json"
    wallet = json.loads(path.read_text(encoding="utf-8"))[role]
    if chain == "evm":
        return {"role": role, "chain": chain, "address": wallet["evm_address"],
                "signature": evm_sign_message(int(wallet["evm_private_key"], 16), message)}
    seed = base64.b64decode(wallet["solana_seed"])
    return {"role": role, "chain": chain, "address": wallet["solana_address"],
            "signature_base64": base64.b64encode(ed25519_sign(seed, message.encode())).decode()}


def load_config(path):
    config = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    return validate_config(config)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    detect = sub.add_parser("detect")
    detect.add_argument("--html-file")
    detect.add_argument("--openapi-file")
    detect.add_argument("--base-url", default="")
    for name in ("provision", "refresh", "wallets", "sign", "oauth-complete"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--config", required=True)
        if name == "oauth-complete":
            cmd.add_argument("--role", choices=ROLES, required=True)
            cmd.add_argument("--storage-state-file", required=True)
        if name == "provision":
            cmd.add_argument("--i-confirm-scope-and-test-accounts", action="store_true")
            cmd.add_argument("--attacker-verification")
            cmd.add_argument("--victim-verification")
        if name == "sign":
            cmd.add_argument("--role", choices=ROLES, required=True)
            cmd.add_argument("--chain", choices=("evm", "solana"), required=True)
            cmd.add_argument("--message", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "detect":
            html = Path(args.html_file).read_text(encoding="utf-8", errors="replace") if args.html_file else ""
            openapi = json.loads(Path(args.openapi_file).read_text(encoding="utf-8")) if args.openapi_file else None
            print(json.dumps({
                "candidates": detect_signup(html, openapi, args.base_url),
                "auth_modes": detect_auth_modes(html, args.base_url),
            }, indent=2))
            return 0
        config = load_config(args.config)
        if args.command == "provision":
            if not args.i_confirm_scope_and_test_accounts:
                raise ProvisionError("refusing without --i-confirm-scope-and-test-accounts")
            manual = {"attacker": args.attacker_verification, "victim": args.victim_verification}
            result = provision(config, manual)
        elif args.command == "refresh":
            result = refresh_sessions(config)
        elif args.command == "oauth-complete":
            result = oauth_complete(config, args.role, args.storage_state_file)
        elif args.command == "wallets":
            result = provision_wallets(config)
        else:
            result = sign_wallet_message(config, args.role, args.chain, args.message)
        print(json.dumps(result, indent=2, sort_keys=True))
        # Clean stop, not a failure: a human approval is the next step.
        return 4 if result.get("status") == "awaiting_consent" else 0
    except (ProvisionError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
