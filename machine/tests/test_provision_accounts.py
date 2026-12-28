import base64
import json
import os
import stat
import sys
import threading
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
sys.path.insert(0, str(ROOT / "labs" / "account-provisioner"))
import provision_accounts as pa
from imap_fixture import ImapFixture
from lab import Lab


def test_detect_and_blockers():
    html = '<form action="/register" method="post"><input name="email" type="email"><input name="password" type="password"></form>'
    found = pa.detect_signup(html, base_url="https://example.com")
    assert found[0]["url"] == "https://example.com/register"
    assert pa.find_blockers("Complete the CAPTCHA and phone number") == ["captcha", "phone"]
    spec = {"paths": {"/api/signup": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"email": {}, "password": {}}}}}}}}}}
    assert pa.detect_signup(openapi=spec, base_url="https://example.com")[0]["source"] == "openapi"


def test_config_guardrails(tmp_path):
    config = {
        "base_url": "https://example.com", "program_allows_test_accounts": True,
        "email_alias_template": "jesse+{role}@mailinator.com", "state_dir": str(tmp_path),
    }
    try:
        pa.validate_config(config)
        raise AssertionError("disposable domain accepted")
    except pa.ProvisionError as exc:
        assert "disposable" in str(exc)


def test_lab_provision_idor_and_secret_hygiene(tmp_path):
    inbox = tmp_path / "inbox"
    lab = Lab(inbox)
    server = lab.serve()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scope = tmp_path / "scope.txt"
    scope.write_text("127.0.0.1\n", encoding="utf-8")
    config = {
        "base_url": f"http://127.0.0.1:{port}",
        "scope_file": str(scope),
        "program_allows_test_accounts": True,
        "email_alias_template": "jesse+{role}@example.com",
        "state_dir": str(tmp_path / "state"),
        "inbox": {"type": "local_dir", "path": str(inbox)},
        "rate_limit_seconds": 1,
        "inbox_wait_attempts": 1,
    }
    try:
        result = pa.provision(config)
        assert result["roles"]["attacker"]["session_alive"]
        assert result["roles"]["victim"]["session_alive"]
        credentials = json.loads((tmp_path / "state" / "credentials.json").read_text())
        rendered = json.dumps(result)
        for role in pa.ROLES:
            assert credentials[role]["password"] not in rendered
            mode = stat.S_IMODE(os.stat(tmp_path / "state" / f"{role}-storage-state.json").st_mode)
            assert mode == 0o600
        assert stat.S_IMODE(os.stat(tmp_path / "state" / "credentials.json").st_mode) == 0o600

        state = json.loads((tmp_path / "state" / "attacker-storage-state.json").read_text())
        cookie = state["cookies"][0]
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/objects/victim",
            headers={"Cookie": f"{cookie['name']}={cookie['value']}"})
        with urllib.request.urlopen(request) as response:
            assert json.loads(response.read())["secret_note"] == "victim-private-note"

        refreshed = pa.refresh_sessions(config)
        assert all(item["session_alive"] for item in refreshed["roles"].values())
    finally:
        server.shutdown()
        server.server_close()


def run_captcha_lab(tmp_path, mode, token=None, context="signup"):
    inbox = tmp_path / mode / "inbox"
    lab = Lab(inbox, captcha_mode=mode)
    server = lab.serve()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    scope = tmp_path / mode / "scope.txt"
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text("127.0.0.1\n", encoding="utf-8")
    config = {
        "base_url": f"http://127.0.0.1:{port}",
        "scope_file": str(scope),
        "program_allows_test_accounts": True,
        "program_allows_security_testing": True,
        "email_alias_template": "jesse+{role}@example.com",
        "state_dir": str(tmp_path / mode / "state"),
        "inbox": {"type": "local_dir", "path": str(inbox)},
        "rate_limit_seconds": 0.1,
        "inbox_wait_attempts": 1,
        "endpoints": {"alternate_signup": "/api/register"},
        "captcha": {
            "field": "captcha_token",
            "solved_token_env": "GG_LAB_CAPTCHA_TOKEN",
            "solved_token_context": context,
        },
    }
    old = os.environ.get("GG_LAB_CAPTCHA_TOKEN")
    if token:
        os.environ["GG_LAB_CAPTCHA_TOKEN"] = token
    else:
        os.environ.pop("GG_LAB_CAPTCHA_TOKEN", None)
    try:
        return pa.provision(config)
    finally:
        if old is None:
            os.environ.pop("GG_LAB_CAPTCHA_TOKEN", None)
        else:
            os.environ["GG_LAB_CAPTCHA_TOKEN"] = old
        server.shutdown()
        server.server_close()


def test_captcha_implementation_probes(tmp_path):
    cases = [
        ("client_only", None, "signup", "omit_field_client_side_only"),
        ("empty", None, "signup", "empty_value"),
        ("replay", "solved-once", "signup", "token_replay"),
        ("cross", "other-endpoint-token", "other_endpoint", "cross_endpoint_token_binding"),
        ("api_open", None, "signup", "alternate_endpoint_no_captcha"),
        ("threshold", None, "signup", "threshold_after_n"),
    ]
    for mode, token, context, pattern in cases:
        result = run_captcha_lab(tmp_path, mode, token, context)
        assert result["roles"]["attacker"]["session_alive"], mode
        assert result["roles"]["victim"]["session_alive"], mode
        assert pattern in result["captcha_finding"]["patterns"], (mode, result["captcha_finding"])
        rendered = json.dumps(result)
        if token:
            assert token not in rendered
        evidence = Path(result["captcha_finding"]["evidence_file"])
        assert stat.S_IMODE(os.stat(evidence).st_mode) == 0o600
        if token:
            assert token not in evidence.read_text()

    # Sound server-side single-use CAPTCHA: attacker uses the one solved
    # token, victim replay is refused, and the tool stops for a human.
    try:
        run_captcha_lab(tmp_path, "safe", "solved-once")
        raise AssertionError("safe CAPTCHA fixture provisioned both roles")
    except pa.ProvisionError as exc:
        assert "captcha" in str(exc)
        assert "solved-once" not in str(exc)


def test_wallet_signing_and_hygiene(tmp_path):
    config = {
        "base_url": "https://example.com", "program_allows_test_accounts": True,
        "email_alias_template": "jesse+{role}@example.com", "state_dir": str(tmp_path / "state"),
    }
    result = pa.provision_wallets(config)
    wallets = json.loads((tmp_path / "state" / "wallets.json").read_text())
    rendered = json.dumps(result)
    assert wallets["attacker"]["evm_private_key"] not in rendered
    assert wallets["attacker"]["solana_seed"] not in rendered
    assert stat.S_IMODE(os.stat(tmp_path / "state" / "wallets.json").st_mode) == 0o600

    evm = pa.sign_wallet_message(config, "attacker", "evm", "gg lab sign-in")
    assert pa.evm_recover_message("gg lab sign-in", evm["signature"]).lower() == evm["address"].lower()
    solana = pa.sign_wallet_message(config, "victim", "solana", "gg lab sign-in")
    seed = base64.b64decode(wallets["victim"]["solana_seed"])
    assert pa.ed25519_verify(pa.ed25519_public(seed), b"gg lab sign-in",
                             base64.b64decode(solana["signature_base64"]))


def start_lab(tmp_path, name, lab):
    server = lab.serve()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scope = tmp_path / name / "scope.txt"
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text("127.0.0.1\n", encoding="utf-8")
    return server, server.server_address[1], scope


def base_config(tmp_path, name, port, scope, **extra):
    config = {
        "base_url": f"http://127.0.0.1:{port}",
        "scope_file": str(scope),
        "program_allows_test_accounts": True,
        "email_alias_template": "hunter+{role}@example.com",
        "state_dir": str(tmp_path / name / "state"),
        "rate_limit_seconds": 0.1,
        "inbox_wait_attempts": 3,
    }
    config.update(extra)
    return config


def imap_inbox_config(fixture, port):
    return {
        "type": "imap", "host": "127.0.0.1", "port": port, "ssl": False,
        "username": fixture.username, "password_env": "GG_LAB_IMAP_PASSWORD",
        "mailbox": "INBOX",
    }


def test_imap_adapter_local_fixture(tmp_path):
    fixture = ImapFixture()
    imap_server = fixture.serve()
    threading.Thread(target=imap_server.serve_forever, daemon=True).start()
    lab = Lab(tmp_path / "imap" / "inbox", mail_sink=fixture.add_message)
    server, port, scope = start_lab(tmp_path, "imap", lab)
    config = base_config(
        tmp_path, "imap", port, scope,
        inbox=imap_inbox_config(fixture, imap_server.server_address[1]))
    os.environ["GG_LAB_IMAP_PASSWORD"] = fixture.password
    try:
        result = pa.provision(config)
        assert result["roles"]["attacker"]["session_alive"]
        assert result["roles"]["victim"]["session_alive"]
        assert fixture.logins >= 2
        rendered = json.dumps(result)
        assert fixture.password not in rendered
        state_files = Path(config["state_dir"]).glob("*")
        for path in state_files:
            assert fixture.password not in path.read_text()

        # A password in config is refused; env is the only route.
        bad = dict(config, inbox=dict(config["inbox"], password="hunter2"))
        try:
            pa.validate_config(bad)
            raise AssertionError("inbox password in config accepted")
        except pa.ProvisionError as exc:
            assert "environment variable" in str(exc)

        # Missing env var names the variable, never a value.
        os.environ.pop("GG_LAB_IMAP_PASSWORD")
        try:
            pa.read_imap_inbox(config["inbox"], "hunter+attacker@example.com")
            raise AssertionError("missing IMAP env accepted")
        except pa.ProvisionError as exc:
            assert "GG_LAB_IMAP_PASSWORD" in str(exc)
    finally:
        os.environ.pop("GG_LAB_IMAP_PASSWORD", None)
        server.shutdown()
        server.server_close()
        imap_server.shutdown()
        imap_server.server_close()


def test_magic_link_adapter(tmp_path):
    fixture = ImapFixture()
    imap_server = fixture.serve()
    threading.Thread(target=imap_server.serve_forever, daemon=True).start()
    lab = Lab(tmp_path / "magic" / "inbox", auth_mode="magic_link",
              mail_sink=fixture.add_message)
    server, port, scope = start_lab(tmp_path, "magic", lab)
    config = base_config(
        tmp_path, "magic", port, scope, auth_mode="magic_link",
        inbox=imap_inbox_config(fixture, imap_server.server_address[1]),
        endpoints={"magic_link": "/auth/magic-link", "me": "/me"})
    os.environ["GG_LAB_IMAP_PASSWORD"] = fixture.password
    try:
        result = pa.provision(config)
        assert result["status"] == "provisioned"
        for role in pa.ROLES:
            assert result["roles"][role]["session_alive"]
            mode = stat.S_IMODE(os.stat(
                Path(config["state_dir"]) / f"{role}-storage-state.json").st_mode)
            assert mode == 0o600
        credentials = json.loads(
            (Path(config["state_dir"]) / "credentials.json").read_text())
        for role in pa.ROLES:
            assert "password" not in credentials[role]
        rendered = json.dumps(result)
        assert fixture.password not in rendered
        assert "token=" not in rendered

        refreshed = pa.refresh_sessions(config)
        assert all(item["session_alive"] for item in refreshed["roles"].values())

        modes = pa.detect_auth_modes(
            '<p>magic link</p><form action="/auth/magic-link" method="post">'
            '<input name="email" type="email"></form>',
            base_url="https://example.com")
        assert modes[0]["mode"] == "magic_link"
    finally:
        os.environ.pop("GG_LAB_IMAP_PASSWORD", None)
        server.shutdown()
        server.server_close()
        imap_server.shutdown()
        imap_server.server_close()


def human_approve(port, email):
    """Play the operator: submit the consent form, keep the cookies."""
    import http.cookiejar
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode({
        "email": email, "redirect_uri": "/oauth/callback", "state": "lab-state",
    }).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/oauth/approve", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with opener.open(request) as response:
        assert response.status == 200
    cookies = [{
        "name": cookie.name, "value": cookie.value, "domain": "127.0.0.1",
        "path": "/", "expires": -1, "httpOnly": True, "secure": False,
        "sameSite": "Lax",
    } for cookie in jar]
    return {"cookies": cookies, "origins": []}


def test_oauth_adapter_consent_stop_and_refresh(tmp_path):
    lab = Lab(tmp_path / "oauth" / "inbox", auth_mode="oauth")
    server, port, scope = start_lab(tmp_path, "oauth", lab)
    authorize = ("/oauth/authorize?client_id=gg-lab&response_type=code"
                 "&redirect_uri=/oauth/callback&state=lab-state")
    config = base_config(
        tmp_path, "oauth", port, scope, auth_mode="oauth",
        oauth={"provider_name": "gg-lab", "authorize_url": authorize},
        endpoints={"me": "/me"})
    try:
        # Provider password in config is refused outright.
        bad = dict(config, oauth=dict(config["oauth"], provider_password="hunter2"))
        try:
            pa.validate_config(bad)
            raise AssertionError("provider password in config accepted")
        except pa.ProvisionError as exc:
            assert "never be stored" in str(exc)

        # First run stops cleanly at consent. No session, no approval
        # submitted by the tool, pending file mode 600.
        result = pa.provision(config)
        assert result["status"] == "awaiting_consent"
        assert lab.approve_count == 0
        for role in pa.ROLES:
            item = result["roles"][role]
            assert item["status"] == "awaiting_consent"
            assert not item["session_alive"]
            assert "approve consent once" in item["next_step"]
            pending = Path(item["pending_file"])
            assert stat.S_IMODE(os.stat(pending).st_mode) == 0o600
            assert not (Path(config["state_dir"]) / f"{role}-storage-state.json").exists()

        # The operator approves once per role in a browser and exports
        # storageState; oauth-complete validates and saves it.
        for role in pa.ROLES:
            exported = tmp_path / "oauth" / f"{role}-export.json"
            exported.write_text(json.dumps(
                human_approve(port, f"hunter+{role}@example.com")), encoding="utf-8")
            completed = pa.oauth_complete(config, role, str(exported))
            assert completed["roles"][role]["session_alive"]
            assert not (Path(config["state_dir"]) / f"{role}-oauth-pending.json").exists()
        assert lab.approve_count == 2

        # App sessions expire; refresh re-authorizes silently on the
        # consent already granted, with no new approval submitted.
        lab.expire_app_sessions()
        refreshed = pa.refresh_sessions(config)
        assert refreshed["status"] == "provisioned"
        assert all(item["session_alive"] for item in refreshed["roles"].values())
        assert lab.approve_count == 2

        # Without the provider cookie, refresh stops at consent again
        # instead of trying to get past it.
        for role in pa.ROLES:
            path = Path(config["state_dir"]) / f"{role}-storage-state.json"
            state = json.loads(path.read_text())
            state["cookies"] = [c for c in state["cookies"]
                                if c["name"] != "provider_session"]
            path.write_text(json.dumps(state), encoding="utf-8")
        lab.expire_app_sessions()
        stopped = pa.refresh_sessions(config)
        assert stopped["status"] == "awaiting_consent"
        assert lab.approve_count == 2

        modes = pa.detect_auth_modes(
            '<a href="/oauth/authorize?client_id=x">Continue with OAuth</a>',
            base_url="https://example.com")
        assert modes[0]["mode"] == "oauth"
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    import tempfile
    test_detect_and_blockers()
    with tempfile.TemporaryDirectory() as tmp:
        test_config_guardrails(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_lab_provision_idor_and_secret_hygiene(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_captcha_implementation_probes(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_wallet_signing_and_hygiene(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_imap_adapter_local_fixture(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_magic_link_adapter(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        test_oauth_adapter_consent_stop_and_refresh(Path(tmp))
    print("provision_accounts tests PASS")
