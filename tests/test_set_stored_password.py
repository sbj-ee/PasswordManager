import pytest

import set_stored_password as setpw
from PasswordManager import KEY_ENV_VAR, PasswordManager

KEY = "k" * 32
SID = "100"


@pytest.fixture
def env(monkeypatch, tmp_path, mocker):
    """Returns a factory for PasswordManagers sharing the test's state file."""
    mocker.patch.object(setpw, "load_dotenv")
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    monkeypatch.delenv("SS_SECRET_ID", raising=False)
    state_file = str(tmp_path / "state.json")
    mocker.patch.object(
        setpw, "PasswordManager",
        side_effect=lambda key, sid: PasswordManager(key, sid, state_file=state_file),
    )
    return lambda sid=SID: PasswordManager(KEY.encode(), sid, state_file=state_file)


def answers(mocker, *values):
    return mocker.patch.object(setpw, "getpass", side_effect=list(values))


def test_stores_new_password(env, mocker, capsys):
    prompt = answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_OK
    assert f"new password stored for secret {SID}" in capsys.readouterr().out
    assert env().has_password_changed("pw") is False
    assert SID in prompt.call_args_list[0].args[0]


def test_stores_under_the_given_secret_only(env, mocker):
    answers(mocker, "pw", "pw")
    setpw.main(["--secret-id", "200"])
    assert env("200").is_initialized()
    assert not env(SID).is_initialized()


def test_secret_id_from_env(env, monkeypatch, mocker):
    monkeypatch.setenv("SS_SECRET_ID", "300")
    answers(mocker, "pw", "pw")
    assert setpw.main([]) == setpw.EXIT_OK
    assert env("300").is_initialized()


def test_no_secret_id_is_usage_error(env, mocker):
    prompt = answers(mocker)
    with pytest.raises(SystemExit) as exc:
        setpw.main([])
    assert exc.value.code == 2
    prompt.assert_not_called()


def test_reports_already_current(env, mocker, capsys):
    env().set_password("pw")
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_OK
    assert "unchanged" in capsys.readouterr().out


def test_mismatched_confirmation_stores_nothing(env, mocker):
    answers(mocker, "pw", "typo")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert not env().is_initialized()


def test_empty_password_rejected(env, mocker):
    answers(mocker, "")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert not env().is_initialized()


def test_missing_key(env, monkeypatch, mocker, capsys):
    monkeypatch.delenv(KEY_ENV_VAR)
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert KEY_ENV_VAR in capsys.readouterr().err
