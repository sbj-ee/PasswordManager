import http.server
import json
import os
import runpy
import stat
import sys
import threading

import pytest
import requests
from delinea.secrets.server import SecretServerError

import check_stored_passwd as check
from PasswordManager import (
    AUDIT_LOG_ENV_VAR,
    KEY_ENV_VAR,
    KEY_FILE_ENV_VAR,
    STATE_FILE_ENV_VAR,
    PasswordManager,
    decode_key,
)

KEY = "0f" * 32  # obviously fake test key  # pragma: allowlist secret
SID = "1"
SS_ENV = {
    "SS_URL": "https://ss.example.com/SecretServer/",
    "SS_USERNAME": "svc",
    "SS_DOMAIN": "CORP",
    "SS_PASSWORD": "pw",  # pragma: allowlist secret
}


@pytest.fixture
def env(monkeypatch, tmp_path, mocker):
    """Isolated environment: no real .env, temp state/audit files, SS settings set.

    Returns a factory for PasswordManagers sharing the test's state file.
    """
    mocker.patch.object(check, "load_dotenv")
    mocker.patch.object(check, "login", return_value={"Authorization": "Bearer t"})
    for var in (*SS_ENV, "SS_API_URL", "SS_SECRET_ID", "SS_CA_BUNDLE",
                "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", KEY_ENV_VAR, KEY_FILE_ENV_VAR):
        monkeypatch.delenv(var, raising=False)
    for var, value in SS_ENV.items():
        monkeypatch.setenv(var, value)
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    state_file = str(tmp_path / "state.json")
    monkeypatch.setenv(STATE_FILE_ENV_VAR, state_file)
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "audit.log"))
    return lambda sid=SID: PasswordManager(decode_key(KEY), sid, state_file=state_file)


def audit_records(tmp_path):
    path = tmp_path / "audit.log"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def fake_secret(mocker, username="svc_app", password="current"):  # pragma: allowlist secret
    # "current" never appears in normal output, so tests can assert it is not leaked
    return mocker.patch.object(check, "get_secret_creds", return_value=(username, password))


def test_unchanged_exits_0(env, mocker, capsys):
    env().set_password("current")
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED
    out = capsys.readouterr().out
    assert "has not changed" in out
    assert "current" not in out  # password never printed


def test_changed_exits_1(env, mocker, capsys):
    env().set_password("old")
    fake_secret(mocker, password="Rotated-Pa55word")  # pragma: allowlist secret
    assert check.main(["--secret-id", SID]) == check.EXIT_CHANGED
    out = capsys.readouterr().out
    assert "differs" in out
    assert "Rotated-Pa55word" not in out


def test_without_accept_change_is_not_stored(env, mocker):
    pm = env()
    pm.set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    assert check.main(["--secret-id", SID]) == check.EXIT_CHANGED
    assert check.main(["--secret-id", SID]) == check.EXIT_CHANGED
    assert pm.has_password_changed("old") is False


def test_accept_stores_change_and_exits_3(env, mocker, capsys, tmp_path):
    pm = env()
    pm.set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ACCEPTED == 3
    out = capsys.readouterr().out
    assert f"accepted new password for secret {SID}" in out
    assert "new-pw" not in out
    assert pm.has_password_changed("new-pw") is False
    assert pm.get_last_hash() == pm.fingerprint("old")
    # Next run sees the accepted password as current
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_UNCHANGED
    [record] = audit_records(tmp_path)
    assert (record["secret_id"], record["event"]) == (SID, "accepted")
    assert stat.S_IMODE(os.stat(tmp_path / "audit.log").st_mode) == 0o600
    raw = (tmp_path / "audit.log").read_text()
    assert "new-pw" not in raw and pm.fingerprint("new-pw") not in raw


def test_accept_with_no_change_writes_nothing(env, mocker):
    pm = env()
    pm.set_password("current")
    fake_secret(mocker)
    save = mocker.spy(PasswordManager, "_write_all")
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_UNCHANGED
    save.assert_not_called()
    assert pm.get_password_history() == []


def test_accept_only_touches_the_requested_secret(env, mocker):
    env("1").set_password("old")
    env("2").set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    check.main(["--secret-id", "1", "--accept"])
    assert env("1").has_password_changed("new-pw") is False
    assert env("2").has_password_changed("old") is False


def test_accept_does_not_initialize_an_unknown_secret(env, mocker, capsys):
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    assert "set_stored_password.py" in capsys.readouterr().err
    assert not env().is_initialized()
    creds.assert_not_called()


def test_accept_failure_exits_2(env, mocker, capsys, tmp_path):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    mocker.patch.object(PasswordManager, "_write_all", side_effect=OSError("disk full"))
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    captured = capsys.readouterr()
    assert "differs" in captured.out
    assert "change detected but not accepted: disk full" in captured.err
    assert [r["event"] for r in audit_records(tmp_path)] == ["accept_failed"]


def test_compares_against_the_requested_secret_only(env, mocker):
    env("1").set_password("current")
    env("2").set_password("something else")
    fake_secret(mocker)
    assert check.main(["--secret-id", "1"]) == check.EXIT_UNCHANGED
    assert check.main(["--secret-id", "2"]) == check.EXIT_CHANGED


def test_nothing_stored_for_this_secret_exits_2(env, mocker, capsys):
    env("999").set_password("current")
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert f"set_stored_password.py --secret-id {SID}" in capsys.readouterr().err
    creds.assert_not_called()


def test_missing_key_exits_2(env, monkeypatch, mocker, capsys):
    monkeypatch.delenv(KEY_ENV_VAR)
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert KEY_ENV_VAR in capsys.readouterr().err


def test_missing_ss_config_exits_2(env, monkeypatch, capsys):
    env().set_password("current")
    monkeypatch.delenv("SS_PASSWORD")
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert "SS_PASSWORD" in capsys.readouterr().err


@pytest.mark.parametrize("exc", [
    requests.ConnectionError("down"),
    requests.exceptions.SSLError("down: certificate verify failed"),
    SecretServerError("down"),
    KeyError("down"),
])
def test_any_failure_exits_2_not_1(env, mocker, capsys, exc):
    env().set_password("current")
    mocker.patch.object(check, "get_secret_creds", side_effect=exc)
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert "down" in capsys.readouterr().err


def test_secret_id_from_env(env, monkeypatch, mocker):
    env("42").set_password("current")
    monkeypatch.setenv("SS_SECRET_ID", "42")
    creds = fake_secret(mocker)
    assert check.main([]) == check.EXIT_UNCHANGED
    assert creds.call_args.args[0] == "42"


def test_no_secret_id_is_usage_error(env):
    with pytest.raises(SystemExit) as exc:
        check.main([])
    assert exc.value.code == 2


# -- configuration ---------------------------------------------------------------


def test_ss_config_derives_api_url():
    cfg = check.ss_config(SS_ENV)
    assert cfg["base_url"] == "https://ss.example.com/SecretServer"
    assert cfg["api_url"] == "https://ss.example.com/SecretServer/api/v1"
    assert cfg["ca_bundle"] is None


def test_ss_config_api_url_override():
    cfg = check.ss_config({**SS_ENV, "SS_API_URL": "https://SS.example.com:443/api/v2/"})
    assert cfg["api_url"] == "https://SS.example.com:443/api/v2"


def test_ss_config_ca_bundle(tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    assert check.ss_config({**SS_ENV, "SS_CA_BUNDLE": str(ca)})["ca_bundle"] == str(ca)


def test_ss_config_missing_ca_bundle_file(tmp_path):
    with pytest.raises(ValueError, match="SS_CA_BUNDLE"):
        check.ss_config({**SS_ENV, "SS_CA_BUNDLE": str(tmp_path / "nope.pem")})


def test_ca_bundle_is_exported_for_the_sdk(env, monkeypatch, tmp_path, mocker):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    monkeypatch.setenv("SS_CA_BUNDLE", str(ca))
    env().set_password("current")
    fake_secret(mocker)
    check.main(["--secret-id", SID])
    assert os.environ["REQUESTS_CA_BUNDLE"] == str(ca)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE")


def test_no_ca_bundle_leaves_requests_env_alone(env, mocker):
    env().set_password("current")
    fake_secret(mocker)
    check.main(["--secret-id", SID])
    assert "REQUESTS_CA_BUNDLE" not in os.environ


# -- Secret Server request -------------------------------------------------------


class FakeResponse:
    def __init__(self, status, items):
        self.status_code = status
        self._items = items

    def json(self):
        return {"items": self._items}


@pytest.fixture
def authorizer(mocker):
    auth = mocker.patch.object(check, "NoRedirectAuthorizer").return_value
    auth.headers.return_value = {"Authorization": "Bearer t"}
    return auth


def fetch(cfg, **kwargs):
    return check.get_secret_creds("7", cfg, check.login(cfg), **kwargs)


OK_ITEMS = [
    {"slug": "username", "itemValue": "svc_app"},
    {"slug": "password", "itemValue": "s3cret"},  # pragma: allowlist secret
    {"slug": "notes", "itemValue": "x"},
]


def test_get_secret_creds_parses_items(authorizer, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    assert fetch(check.ss_config(SS_ENV)) == ("svc_app", "s3cret")
    assert get.call_args.args[0] == "https://ss.example.com/SecretServer/api/v1/secrets/7"


def test_get_secret_creds_verifies_tls_by_default(authorizer, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    fetch(check.ss_config(SS_ENV))
    assert get.call_args.kwargs["verify"] is True


def test_get_secret_creds_uses_ca_bundle(authorizer, mocker, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    fetch(check.ss_config({**SS_ENV, "SS_CA_BUNDLE": str(ca)}))
    assert get.call_args.kwargs["verify"] == str(ca)


@pytest.mark.parametrize("status", [403, 304, 302, 201, 204, 500])
def test_get_secret_creds_only_accepts_200(authorizer, mocker, status):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(status, OK_ITEMS))
    with pytest.raises(RuntimeError, match=str(status)):
        fetch(check.ss_config(SS_ENV))


def test_get_secret_creds_does_not_follow_redirects(authorizer, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    fetch(check.ss_config(SS_ENV))
    assert get.call_args.kwargs["allow_redirects"] is False


def test_get_secret_creds_non_json(authorizer, mocker):
    resp = FakeResponse(200, [])
    resp.json = mocker.Mock(side_effect=ValueError("bad"))
    mocker.patch.object(check.requests, "get", return_value=resp)
    with pytest.raises(RuntimeError, match="not JSON"):
        fetch(check.ss_config(SS_ENV))


def test_get_secret_creds_missing_password(authorizer, mocker):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS[:1]))
    with pytest.raises(RuntimeError, match="missing"):
        fetch(check.ss_config(SS_ENV))


def test_login_failure_hints_at_ca_bundle(authorizer):
    authorizer.headers.side_effect = SecretServerError(
        "Unable to detect server type via health check endpoints."
    )
    with pytest.raises(RuntimeError, match="SS_CA_BUNDLE"):
        fetch(check.ss_config(SS_ENV))


@pytest.mark.parametrize("exc, text", [
    (SecretServerError("bad creds"), "bad creds"),
    (RuntimeError("plain"), "plain"),
    (KeyError(), "KeyError"),
])
def test_describe(exc, text):
    assert text in check.describe(exc)


def test_no_global_requests_patching():
    # The old no_ssl_verification() helper monkeypatched requests.Session.
    assert not hasattr(check, "no_ssl_verification")
    assert requests.Session.merge_environment_settings.__module__ == "requests.sessions"


# -- #2 https and same-host ------------------------------------------------------


@pytest.mark.parametrize("url", [
    "http://ss.example.com/SecretServer",
    "HTTP://ss.example.com/SecretServer",
    "ftp://ss.example.com/",
    "ss.example.com/SecretServer",
    "https:///SecretServer",
    "https://user:pw@ss.example.com/SecretServer",  # pragma: allowlist secret
    "https://ss.example.com/SecretServer?x=1",
    "https://ss.example.com:notaport/",
])
def test_ss_url_must_be_plain_https(url):
    with pytest.raises(ValueError, match="SS_URL"):
        check.ss_config({**SS_ENV, "SS_URL": url})


@pytest.mark.parametrize("api_url, msg", [
    ("http://ss.example.com/SecretServer/api/v1", "https"),
    ("https://evil.example.net/api/v1", "same host"),
    ("https://ss.example.com:8443/SecretServer/api/v1", "same host"),
    ("https://ss.example.com.evil.example.net/api/v1", "same host"),
])
def test_api_url_must_be_https_on_the_same_host(api_url, msg):
    with pytest.raises(ValueError, match=msg):
        check.ss_config({**SS_ENV, "SS_API_URL": api_url})


def test_ss_url_explicit_default_port_is_same_host():
    cfg = check.ss_config({**SS_ENV, "SS_URL": "https://ss.example.com:443/SS",
                           "SS_API_URL": "https://ss.example.com/SS/api/v1"})
    assert cfg["api_url"] == "https://ss.example.com/SS/api/v1"


def test_http_ss_url_exits_2_before_login(env, monkeypatch, capsys):
    env().set_password("current")
    monkeypatch.setenv("SS_URL", "http://ss.example.com/SecretServer")
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert "https://" in capsys.readouterr().err
    check.login.assert_not_called()


# -- #4 exit codes and audit log -------------------------------------------------


def test_exit_codes_are_distinct():
    codes = {check.EXIT_UNCHANGED, check.EXIT_CHANGED, check.EXIT_ERROR, check.EXIT_ACCEPTED}
    assert codes == {0, 1, 2, 3}


def test_changed_without_accept_is_audited(env, mocker, tmp_path):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    assert check.main(["--secret-id", SID]) == check.EXIT_CHANGED
    [record] = audit_records(tmp_path)
    assert record["event"] == "changed"
    assert record["tool"] == "check_stored_passwd"


def test_unchanged_is_not_audited(env, mocker, tmp_path):
    env().set_password("current")
    fake_secret(mocker)
    check.main(["--secret-id", SID])
    assert audit_records(tmp_path) == []


def test_audit_failure_after_accept_exits_2(env, mocker, capsys, monkeypatch, tmp_path):
    pm = env()
    pm.set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "missing-dir" / "audit.log"))
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    assert "accepted but not audited" in capsys.readouterr().err
    assert pm.has_password_changed("new-pw") is False  # stored nonetheless


def test_audit_failure_without_accept_still_exits_1(env, mocker, capsys, monkeypatch, tmp_path):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "missing-dir" / "audit.log"))
    assert check.main(["--secret-id", SID]) == check.EXIT_CHANGED
    assert "warning: cannot write audit log" in capsys.readouterr().err


def test_accept_failure_with_audit_failure_exits_2(env, mocker, capsys, monkeypatch, tmp_path):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    mocker.patch.object(PasswordManager, "_write_all", side_effect=OSError("disk full"))
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "missing-dir" / "audit.log"))
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    assert "warning: cannot write audit log" in capsys.readouterr().err


# -- #6 numeric secret IDs -------------------------------------------------------


@pytest.mark.parametrize("bad", ["abc", "12a", "../1", "1/2", "-1", "1.0", "", " ",
                                 "\u0661\u0662", "１２"])
def test_secret_id_must_be_digits(env, mocker, bad):
    creds = fake_secret(mocker)
    with pytest.raises(SystemExit) as exc:
        check.main(["--secret-id", bad])
    assert exc.value.code == 2
    creds.assert_not_called()


def test_secret_id_from_env_is_validated(env, monkeypatch, mocker, capsys):
    monkeypatch.setenv("SS_SECRET_ID", "../etc")
    with pytest.raises(SystemExit) as exc:
        check.main([])
    assert exc.value.code == 2
    assert "SS_SECRET_ID" in capsys.readouterr().err


def test_secret_id_is_normalised(env, mocker):
    env("12").set_password("current")
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", "0012"]) == check.EXIT_UNCHANGED
    assert creds.call_args.args[0] == "12"


# -- #7 inherited CA bundles -----------------------------------------------------


@pytest.mark.parametrize("var", ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"])
def test_inherited_ca_bundle_is_neutralised(env, monkeypatch, mocker, capsys, var):
    monkeypatch.setenv(var, "/tmp/attacker-ca.pem")
    env().set_password("current")
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED
    assert var not in os.environ
    assert f"ignoring inherited {var}" in capsys.readouterr().err


def test_ss_ca_bundle_overrides_curl_ca_bundle(tmp_path):
    environ = {"CURL_CA_BUNDLE": "/elsewhere.pem"}
    assert check.use_ca_bundle(str(tmp_path / "ca.pem"), environ) == str(tmp_path / "ca.pem")
    assert environ == {"REQUESTS_CA_BUNDLE": str(tmp_path / "ca.pem")}


def test_default_bundle_path_reported(capsys):
    environ = {}
    assert check.use_ca_bundle(None, environ) == requests.certs.where()
    assert capsys.readouterr().err == ""


def test_verbose_reports_bundle_and_username(env, mocker, capsys):
    env().set_password("current")
    fake_secret(mocker)
    check.main(["--secret-id", SID, "--verbose"])
    captured = capsys.readouterr()
    assert "tls: verifying Secret Server certificate with" in captured.err
    assert "(user svc_app)" in captured.out


# -- #14 username only with --verbose --------------------------------------------


def test_username_not_printed_by_default(env, mocker, capsys):
    env().set_password("current")
    fake_secret(mocker)
    check.main(["--secret-id", SID])
    out = capsys.readouterr().out
    assert "svc_app" not in out
    assert out.startswith(f"secret {SID}: ")


# -- #9 permissions --------------------------------------------------------------


def test_warns_on_group_readable_state_file(env, mocker, capsys):
    pm = env()
    pm.set_password("current")
    os.chmod(pm.state_file, 0o644)
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED
    assert "state file" in capsys.readouterr().err


def test_warns_on_group_readable_env_file(env, mocker, capsys, tmp_path):
    env().set_password("current")
    fake_secret(mocker)
    dotenv = tmp_path / ".env"
    dotenv.write_text("X=1\n")
    dotenv.chmod(0o644)
    mocker.patch.object(check, "Path", return_value=mocker.Mock(
        with_name=mocker.Mock(return_value=dotenv)))
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED
    assert ".env" in capsys.readouterr().err


def test_key_file_used(env, monkeypatch, mocker, tmp_path):
    key_file = tmp_path / "hmac.key"
    key_file.write_text(KEY)
    key_file.chmod(0o600)
    env().set_password("current")
    monkeypatch.delenv(KEY_ENV_VAR)
    monkeypatch.setenv(KEY_FILE_ENV_VAR, str(key_file))
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED


def test_legacy_state_is_upgraded_by_a_check(env, mocker, tmp_path):
    import hashlib
    import hmac

    state_file = tmp_path / "state.json"
    legacy = hmac.new(KEY.encode(), b"current", hashlib.sha256).hexdigest()
    state_file.write_text(json.dumps({"secrets": {SID: {"current": legacy, "history": []}}}))
    fake_secret(mocker)
    assert check.main(["--secret-id", SID]) == check.EXIT_UNCHANGED
    state = json.loads(state_file.read_text())
    assert state["version"] == 2
    assert state["secrets"][SID]["current"] == env().fingerprint("current")


def test_script_entry_point(monkeypatch):
    monkeypatch.setattr("sys.argv", ["check_stored_passwd.py", "--secret-id", "abc"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(check.__file__, run_name="__main__")
    assert exc.value.code == 2


# -- login never follows redirects -----------------------------------------------


@pytest.fixture
def http_server():
    """Factory for local servers answering every POST; returns (url, bodies received)."""
    servers = []

    def start(status, body=b"", location=None):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/", received

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


GRANT = {"username": "svc", "password": "pw"}  # pragma: allowlist secret


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_login_does_not_follow_redirects(http_server, status):
    other_url, other_received = http_server(200, b'{"access_token": "t"}')
    url, received = http_server(status, location=other_url)
    with pytest.raises(SecretServerError) as exc:
        check.NoRedirectAuthorizer.get_access_grant(url, GRANT)
    assert "redirect" in check.describe(exc.value)
    assert len(received) == 1
    assert other_received == []


def test_login_returns_the_grant(http_server):
    url, received = http_server(200, b'{"access_token": "t"}')
    assert check.NoRedirectAuthorizer.get_access_grant(url, GRANT) == {"access_token": "t"}
    assert received == [b"username=svc&password=pw"]


def test_login_non_json(http_server):
    url, _ = http_server(200, b"<html>")
    with pytest.raises(SecretServerError) as exc:
        check.NoRedirectAuthorizer.get_access_grant(url, GRANT)
    assert "non-JSON" in check.describe(exc.value)


def test_sdk_login_uses_the_override(mocker):
    # Guards against an SDK update that stops calling get_access_grant.
    mocker.patch.object(check.NoRedirectAuthorizer, "_validate_health_endpoint",
                        return_value=True)
    grant = mocker.patch.object(check.NoRedirectAuthorizer, "get_access_grant",
                                return_value={"access_token": "t", "expires_in": 60})
    auth = check.NoRedirectAuthorizer("https://ss.example.com", "svc", "CORP", "pw")
    assert auth.headers() == {"Authorization": "Bearer t"}
    grant.assert_called_once()


# -- failures outside the check itself still exit 2 ------------------------------


def test_wrong_key_with_accept_exits_2(env, monkeypatch, mocker, capsys):
    env().set_password("current")
    monkeypatch.setenv(KEY_ENV_VAR, "1e" * 32)
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    assert "different HMAC key" in capsys.readouterr().err
    creds.assert_not_called()
    assert env().has_password_changed("current") is False


def test_unreadable_env_file_exits_2(env, mocker, capsys):
    mocker.patch.object(check, "load_dotenv", side_effect=PermissionError(13, "denied"))
    assert check.main(["--secret-id", SID]) == check.EXIT_ERROR
    assert "denied" in capsys.readouterr().err


def test_huge_secret_id_exits_2(env):
    assert check.main(["--secret-id", "9" * 5000]) == check.EXIT_ERROR


def test_missing_dependency_exits_2(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "dotenv", None)
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(check.__file__, run_name="__main__")
    assert exc.value.code == 2
    assert "virtual environment" in capsys.readouterr().err
    with pytest.raises(ImportError):
        runpy.run_path(check.__file__, run_name="imported")


# -- several secrets in one run --------------------------------------------------


def test_several_secrets_use_one_login(env, mocker, capsys):
    for sid in ("1", "2", "3"):
        env(sid).set_password("current")
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", "1", "02", "--secret-id", "3", "1"]) == 0
    assert [c.args[0] for c in creds.call_args_list] == ["1", "2", "3"]
    check.login.assert_called_once()
    assert capsys.readouterr().out.count("has not changed") == 3


def run_mixed(env, mocker, passwords, *args):
    """Check secrets whose stored password is "old"; None means the fetch fails."""
    for sid in passwords:
        env(sid).set_password("old")

    def get(sid, *_):
        if passwords[sid] is None:
            raise RuntimeError("HTTP 403")
        return "svc_app", passwords[sid]

    mocker.patch.object(check, "get_secret_creds", side_effect=get)
    return check.main(["--secret-id", *passwords, *args])


def test_one_failure_does_not_stop_the_others(env, mocker, capsys, tmp_path):
    code = run_mixed(env, mocker, {"1": None, "2": "new", "3": "old"}, "--accept")
    assert code == check.EXIT_ERROR
    captured = capsys.readouterr()
    assert "error: secret 1: HTTP 403" in captured.err
    assert "accepted new password for secret 2" in captured.out
    assert "secret 3: password has not changed" in captured.out
    assert [r["secret_id"] for r in audit_records(tmp_path)] == ["2"]


def test_uninitialised_secret_does_not_stop_the_others(env, mocker, capsys):
    env("2").set_password("current")
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", "1", "2"]) == check.EXIT_ERROR
    assert [c.args[0] for c in creds.call_args_list] == ["2"]
    assert "secret 2: password has not changed" in capsys.readouterr().out


def test_combined_exit_codes(env, mocker):
    assert run_mixed(env, mocker, {"1": "old", "2": "new"}) == check.EXIT_CHANGED
    assert run_mixed(env, mocker, {"3": "old", "4": "new"}, "--accept") == check.EXIT_ACCEPTED
    assert sorted(check.EXIT_PRIORITY) == [0, 1, 2, 3]
    assert min([0, 3, 1], key=check.EXIT_PRIORITY.index) == check.EXIT_CHANGED


# -- overlapping --accept runs ---------------------------------------------------


def test_change_accepted_by_an_overlapping_run_is_reported_once(env, mocker, capsys, tmp_path):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    real = PasswordManager.has_password_changed

    def compare_then_lose_race(self, password):
        changed = real(self, password)
        env().set_password(password)  # the other run accepts it first
        return changed

    mocker.patch.object(PasswordManager, "has_password_changed", compare_then_lose_race)
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_UNCHANGED
    assert "already accepted by another run" in capsys.readouterr().out
    assert audit_records(tmp_path) == []
    assert len(env().get_password_history()) == 1


# -- field names and local accounts ----------------------------------------------


def test_custom_field(authorizer, mocker):
    items = [{"slug": "api-key", "itemValue": "k3y"}]
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, items))
    assert fetch(check.ss_config(SS_ENV), field="api-key") == (None, "k3y")
    with pytest.raises(RuntimeError, match=r"missing the field 'password' \(it has: api-key\)"):
        fetch(check.ss_config(SS_ENV))


def test_empty_field(authorizer, mocker):
    items = [{"slug": "password", "itemValue": ""}]
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, items))
    with pytest.raises(RuntimeError, match="empty"):
        fetch(check.ss_config(SS_ENV))


def test_field_option_is_passed_on(env, mocker):
    env().set_password("current")
    creds = fake_secret(mocker)
    check.main(["--secret-id", SID, "--field", "api-key"])
    assert creds.call_args.args[3] == "api-key"


def test_local_account_sends_no_domain(mocker):
    cfg = check.ss_config({k: v for k, v in SS_ENV.items() if k != "SS_DOMAIN"})
    mocker.patch.object(check.NoRedirectAuthorizer, "_validate_health_endpoint",
                        return_value=True)
    grant = mocker.patch.object(check.NoRedirectAuthorizer, "get_access_grant",
                                return_value={"access_token": "t", "expires_in": 60})
    check.login(cfg)
    assert "domain" not in grant.call_args.args[1]
