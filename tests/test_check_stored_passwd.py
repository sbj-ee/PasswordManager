import pytest
import requests

import check_stored_passwd as check
from PasswordManager import KEY_ENV_VAR, PasswordManager

KEY = "k" * 32
SS_ENV = {
    "SS_URL": "https://ss.example.com/SecretServer/",
    "SS_USERNAME": "svc",
    "SS_DOMAIN": "CORP",
    "SS_PASSWORD": "pw",  # pragma: allowlist secret
}


@pytest.fixture
def env(monkeypatch, tmp_path, mocker):
    """Isolated environment: no real .env, a temp state file, SS settings set."""
    mocker.patch.object(check, "load_dotenv")
    for var in (*SS_ENV, "SS_API_URL", "SS_SECRET_ID", KEY_ENV_VAR):
        monkeypatch.delenv(var, raising=False)
    for var, value in SS_ENV.items():
        monkeypatch.setenv(var, value)
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    state_file = str(tmp_path / "state.json")
    mocker.patch.object(
        check, "PasswordManager",
        side_effect=lambda key: PasswordManager(key, state_file=state_file),
    )
    return PasswordManager(KEY.encode(), state_file=state_file)


def fake_secret(mocker, username="svc_app", password="current"):  # pragma: allowlist secret
    # "current" never appears in normal output, so tests can assert it is not leaked
    return mocker.patch.object(check, "get_secret_creds", return_value=(username, password))


def test_unchanged_exits_0(env, mocker, capsys):
    env.set_password("current")
    fake_secret(mocker)
    assert check.main(["--secret-id", "1"]) == check.EXIT_UNCHANGED
    out = capsys.readouterr().out
    assert "has not changed" in out
    assert "current" not in out  # password never printed


def test_changed_exits_1(env, mocker, capsys):
    env.set_password("old")
    fake_secret(mocker, password="Rotated-Pa55word")  # pragma: allowlist secret
    assert check.main(["--secret-id", "1"]) == check.EXIT_CHANGED
    out = capsys.readouterr().out
    assert "differs" in out
    assert "Rotated-Pa55word" not in out


def test_nothing_stored_exits_2(env, mocker, capsys):
    creds = fake_secret(mocker)
    assert check.main(["--secret-id", "1"]) == check.EXIT_ERROR
    assert "set_stored_password.py" in capsys.readouterr().err
    creds.assert_not_called()


def test_missing_key_exits_2(env, monkeypatch, mocker, capsys):
    monkeypatch.delenv(KEY_ENV_VAR)
    fake_secret(mocker)
    assert check.main(["--secret-id", "1"]) == check.EXIT_ERROR
    assert KEY_ENV_VAR in capsys.readouterr().err


def test_missing_ss_config_exits_2(env, monkeypatch, capsys):
    env.set_password("current")
    monkeypatch.delenv("SS_PASSWORD")
    assert check.main(["--secret-id", "1"]) == check.EXIT_ERROR
    assert "SS_PASSWORD" in capsys.readouterr().err


def test_secret_server_error_exits_2(env, mocker, capsys):
    env.set_password("current")
    mocker.patch.object(check, "get_secret_creds", side_effect=requests.ConnectionError("down"))
    assert check.main(["--secret-id", "1"]) == check.EXIT_ERROR
    assert "down" in capsys.readouterr().err


def test_secret_id_from_env(env, monkeypatch, mocker):
    env.set_password("current")
    monkeypatch.setenv("SS_SECRET_ID", "42")
    creds = fake_secret(mocker)
    check.main([])
    assert creds.call_args.args[0] == "42"


def test_no_secret_id_is_usage_error(env):
    with pytest.raises(SystemExit) as exc:
        check.main([])
    assert exc.value.code == 2


def test_ss_config_derives_api_url():
    cfg = check.ss_config(SS_ENV)
    assert cfg["base_url"] == "https://ss.example.com/SecretServer"
    assert cfg["api_url"] == "https://ss.example.com/SecretServer/api/v1"


def test_ss_config_api_url_override():
    cfg = check.ss_config({**SS_ENV, "SS_API_URL": "https://api.example.com/v2/"})
    assert cfg["api_url"] == "https://api.example.com/v2"


class FakeResponse:
    def __init__(self, status, items):
        self.status_code = status
        self._items = items

    def json(self):
        return {"items": self._items}


@pytest.fixture
def ss_cfg(mocker):
    mocker.patch.object(check, "DomainPasswordGrantAuthorizer").return_value.headers.return_value = {}
    return check.ss_config(SS_ENV)


def test_get_secret_creds_parses_items(ss_cfg, mocker):
    get = mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, [
        {"slug": "username", "itemValue": "svc_app"},
        {"slug": "password", "itemValue": "s3cret"},
        {"slug": "notes", "itemValue": "x"},
    ]))
    assert check.get_secret_creds("7", ss_cfg) == ("svc_app", "s3cret")
    assert get.call_args.args[0] == "https://ss.example.com/SecretServer/api/v1/secrets/7"


def test_get_secret_creds_http_error(ss_cfg, mocker):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(403, []))
    with pytest.raises(RuntimeError, match="403"):
        check.get_secret_creds("7", ss_cfg)


def test_get_secret_creds_missing_password(ss_cfg, mocker):
    mocker.patch.object(check.requests, "get", return_value=FakeResponse(200, [
        {"slug": "username", "itemValue": "svc_app"},
    ]))
    with pytest.raises(RuntimeError, match="missing"):
        check.get_secret_creds("7", ss_cfg)
