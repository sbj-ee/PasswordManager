import os

import pytest
import requests
from delinea.secrets.server import SecretServerError

import check_stored_passwd as check
from PasswordManager import KEY_ENV_VAR, PasswordManager

KEY = "k" * 32
SID = "1"
SS_ENV = {
    "SS_URL": "https://ss.example.com/SecretServer/",
    "SS_USERNAME": "svc",
    "SS_DOMAIN": "CORP",
    "SS_PASSWORD": "pw",  # pragma: allowlist secret
}


@pytest.fixture
def env(monkeypatch, tmp_path, mocker):
    """Isolated environment: no real .env, a temp state file, SS settings set.

    Returns a factory for PasswordManagers sharing the test's state file.
    """
    mocker.patch.object(check, "load_dotenv")
    for var in (*SS_ENV, "SS_API_URL", "SS_SECRET_ID", "SS_CA_BUNDLE",
                "REQUESTS_CA_BUNDLE", KEY_ENV_VAR):
        monkeypatch.delenv(var, raising=False)
    for var, value in SS_ENV.items():
        monkeypatch.setenv(var, value)
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    state_file = str(tmp_path / "state.json")
    mocker.patch.object(
        check, "PasswordManager",
        side_effect=lambda key, sid: PasswordManager(key, sid, state_file=state_file),
    )
    return lambda sid=SID: PasswordManager(KEY.encode(), sid, state_file=state_file)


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


def test_accept_stores_change_and_still_exits_1(env, mocker, capsys):
    pm = env()
    pm.set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_CHANGED
    out = capsys.readouterr().out
    assert f"accepted new password for secret {SID}" in out
    assert "new-pw" not in out
    assert pm.has_password_changed("new-pw") is False
    assert pm.get_last_hash() == pm.fingerprint("old")
    # Next run sees the accepted password as current
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_UNCHANGED


def test_accept_with_no_change_writes_nothing(env, mocker):
    pm = env()
    pm.set_password("current")
    fake_secret(mocker)
    save = mocker.spy(PasswordManager, "_save")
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


def test_accept_failure_exits_2(env, mocker, capsys):
    env().set_password("old")
    fake_secret(mocker, password="new-pw")  # pragma: allowlist secret
    mocker.patch.object(PasswordManager, "_save", side_effect=OSError("disk full"))
    assert check.main(["--secret-id", SID, "--accept"]) == check.EXIT_ERROR
    captured = capsys.readouterr()
    assert "differs" in captured.out
    assert "change detected but not accepted: disk full" in captured.err


def test_compares_against_the_requested_secret_only(env, mocker):
    env("1").set_password("current")
    env("2").set_password("something else")
    fake_secret(mocker)
    assert check.main(["--secret-id", "1"]) == check.EXIT_UNCHANGED
    assert check.main(["--secret-id", "2"]) == check.EXIT_CHANGED


def test_nothing_stored_for_this_secret_exits_2(env, mocker, capsys):
    env("other").set_password("current")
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
    cfg = check.ss_config({**SS_ENV, "SS_API_URL": "https://api.example.com/v2/"})
    assert cfg["api_url"] == "https://api.example.com/v2"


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
    auth = mocker.patch.object(check, "DomainPasswordGrantAuthorizer").return_value
    auth.headers.return_value = {"Authorization": "Bearer t"}
    return auth


OK_ITEMS = [
    {"slug": "username", "itemValue": "svc_app"},
    {"slug": "password", "itemValue": "s3cret"},  # pragma: allowlist secret
    {"slug": "notes", "itemValue": "x"},
]


def test_get_secret_creds_parses_items(authorizer, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    assert check.get_secret_creds("7", check.ss_config(SS_ENV)) == ("svc_app", "s3cret")
    assert get.call_args.args[0] == "https://ss.example.com/SecretServer/api/v1/secrets/7"


def test_get_secret_creds_verifies_tls_by_default(authorizer, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    check.get_secret_creds("7", check.ss_config(SS_ENV))
    assert get.call_args.kwargs["verify"] is True


def test_get_secret_creds_uses_ca_bundle(authorizer, mocker, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS))
    check.get_secret_creds("7", check.ss_config({**SS_ENV, "SS_CA_BUNDLE": str(ca)}))
    assert get.call_args.kwargs["verify"] == str(ca)


def test_get_secret_creds_http_error(authorizer, mocker):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(403, []))
    with pytest.raises(RuntimeError, match="403"):
        check.get_secret_creds("7", check.ss_config(SS_ENV))


def test_get_secret_creds_missing_password(authorizer, mocker):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, OK_ITEMS[:1]))
    with pytest.raises(RuntimeError, match="missing"):
        check.get_secret_creds("7", check.ss_config(SS_ENV))


def test_login_failure_hints_at_ca_bundle(authorizer):
    authorizer.headers.side_effect = SecretServerError(
        "Unable to detect server type via health check endpoints."
    )
    with pytest.raises(RuntimeError, match="SS_CA_BUNDLE"):
        check.get_secret_creds("7", check.ss_config(SS_ENV))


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
