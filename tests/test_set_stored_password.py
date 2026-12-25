import json
import os
import runpy
import sys

import pytest

import set_stored_password as setpw
from PasswordManager import (
    AUDIT_LOG_ENV_VAR,
    KEY_ENV_VAR,
    KEY_FILE_ENV_VAR,
    STATE_FILE_ENV_VAR,
    PasswordManager,
    decode_key,
)

KEY = "0f" * 32  # obviously fake test key  # pragma: allowlist secret
SID = "100"


@pytest.fixture
def env(monkeypatch, tmp_path, mocker):
    """Returns a factory for PasswordManagers sharing the test's state file."""
    mocker.patch.object(setpw, "load_dotenv")
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    monkeypatch.delenv(KEY_FILE_ENV_VAR, raising=False)
    monkeypatch.delenv("SS_SECRET_ID", raising=False)
    state_file = str(tmp_path / "state.json")
    monkeypatch.setenv(STATE_FILE_ENV_VAR, state_file)
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "audit.log"))
    return lambda sid=SID: PasswordManager(decode_key(KEY), sid, state_file=state_file)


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


@pytest.mark.parametrize("bad", ["abc", "1a", "../1", "-5", "\u0661"])
def test_secret_id_must_be_digits(env, mocker, bad):
    prompt = answers(mocker)
    with pytest.raises(SystemExit) as exc:
        setpw.main(["--secret-id", bad])
    assert exc.value.code == 2
    prompt.assert_not_called()


def test_state_file_error_exits_2(env, mocker, capsys, tmp_path):
    (tmp_path / "state.json").write_text("not json")
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert "cannot store password" in capsys.readouterr().err


def test_os_error_exits_2_cleanly(env, mocker, capsys):
    answers(mocker, "pw", "pw")
    mocker.patch.object(PasswordManager, "_write_all", side_effect=PermissionError(13, "denied"))
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    err = capsys.readouterr().err
    assert "cannot store password" in err and "denied" in err
    assert "Traceback" not in err


def test_store_is_audited(env, mocker, tmp_path):
    answers(mocker, "pw", "pw")
    setpw.main(["--secret-id", SID])
    raw = (tmp_path / "audit.log").read_text()
    [record] = [json.loads(line) for line in raw.splitlines()]
    assert (record["event"], record["secret_id"], record["tool"]) == (
        "stored", SID, "set_stored_password")
    assert env().fingerprint("pw") not in raw


def test_audit_failure_is_a_warning(env, mocker, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv(AUDIT_LOG_ENV_VAR, str(tmp_path / "nope" / "audit.log"))
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_OK
    assert "warning: cannot write audit log" in capsys.readouterr().err


def test_bad_key_exits_2(env, monkeypatch, mocker, capsys):
    monkeypatch.setenv(KEY_ENV_VAR, "k" * 32)
    prompt = answers(mocker)
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert "hex" in capsys.readouterr().err
    prompt.assert_not_called()


def test_warns_on_group_readable_state_file(env, mocker, capsys):
    pm = env()
    pm.set_password("old")
    os.chmod(pm.state_file, 0o640)
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_OK
    assert "warning: state file" in capsys.readouterr().err


def test_script_entry_point(monkeypatch):
    monkeypatch.setattr("sys.argv", ["set_stored_password.py", "--secret-id", "abc"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(setpw.__file__, run_name="__main__")
    assert exc.value.code == 2


def test_malformed_entry_exits_2(env, mocker, capsys, tmp_path):
    (tmp_path / "state.json").write_text(
        json.dumps({"version": 2, "secrets": {SID: {"history": []}}}))
    answers(mocker, "pw", "pw")
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert "malformed" in capsys.readouterr().err


def test_unreadable_env_file_exits_2(env, mocker, capsys):
    mocker.patch.object(setpw, "load_dotenv", side_effect=PermissionError(13, "denied"))
    assert setpw.main(["--secret-id", SID]) == setpw.EXIT_ERROR
    assert "denied" in capsys.readouterr().err


def test_missing_dependency_exits_2(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "dotenv", None)
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(setpw.__file__, run_name="__main__")
    assert exc.value.code == 2
    assert "virtual environment" in capsys.readouterr().err
    with pytest.raises(ImportError):
        runpy.run_path(setpw.__file__, run_name="imported")
