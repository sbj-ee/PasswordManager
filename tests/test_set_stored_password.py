import pytest

import set_stored_password as setpw
from PasswordManager import KEY_ENV_VAR, PasswordManager

KEY = "k" * 32


@pytest.fixture
def pm(monkeypatch, tmp_path, mocker):
    mocker.patch.object(setpw, "load_dotenv")
    monkeypatch.setenv(KEY_ENV_VAR, KEY)
    state_file = str(tmp_path / "state.json")
    mocker.patch.object(
        setpw, "PasswordManager",
        side_effect=lambda key: PasswordManager(key, state_file=state_file),
    )
    return PasswordManager(KEY.encode(), state_file=state_file)


def answers(mocker, *values):
    mocker.patch.object(setpw, "getpass", side_effect=list(values))


def test_stores_new_password(pm, mocker, capsys):
    answers(mocker, "pw", "pw")
    assert setpw.main() == setpw.EXIT_OK
    assert "new password stored" in capsys.readouterr().out
    assert pm.has_password_changed("pw") is False


def test_reports_already_current(pm, mocker, capsys):
    pm.set_password("pw")
    answers(mocker, "pw", "pw")
    assert setpw.main() == setpw.EXIT_OK
    assert "unchanged" in capsys.readouterr().out


def test_mismatched_confirmation_stores_nothing(pm, mocker):
    answers(mocker, "pw", "typo")
    assert setpw.main() == setpw.EXIT_ERROR
    assert not pm.is_initialized()


def test_empty_password_rejected(pm, mocker):
    answers(mocker, "")
    assert setpw.main() == setpw.EXIT_ERROR
    assert not pm.is_initialized()


def test_missing_key(pm, monkeypatch, mocker, capsys):
    monkeypatch.delenv(KEY_ENV_VAR)
    answers(mocker, "pw", "pw")
    assert setpw.main() == setpw.EXIT_ERROR
    assert KEY_ENV_VAR in capsys.readouterr().err
