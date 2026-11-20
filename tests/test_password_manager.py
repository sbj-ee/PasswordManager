import json
import os
import stat

import pytest

from PasswordManager import (
    KEY_ENV_VAR,
    PasswordManager,
    StateFileError,
    load_key,
)

KEY = b"k" * 32
SID = "100"


@pytest.fixture
def state_file(tmp_path):
    return str(tmp_path / "state.json")


@pytest.fixture
def pm(state_file):
    return PasswordManager(KEY, SID, state_file=state_file)


def other(state_file, sid="200"):
    return PasswordManager(KEY, sid, state_file=state_file)


def test_fresh_manager_is_empty_and_writes_nothing(pm, state_file):
    assert not pm.is_initialized()
    assert pm.get_current_hash() is None
    assert pm.get_last_hash() is None
    assert pm.get_password_history() == []
    assert not os.path.exists(state_file)


def test_set_password_stores_fingerprint_not_plaintext(pm, state_file):
    assert pm.set_password("hunter2") is True
    raw = open(state_file).read()
    assert "hunter2" not in raw
    assert json.loads(raw)["secrets"][SID]["current"] == pm.fingerprint("hunter2")


def test_state_file_is_owner_only(pm, state_file):
    pm.set_password("a")
    assert stat.S_IMODE(os.stat(state_file).st_mode) == 0o600


def test_same_password_is_not_a_change(pm):
    pm.set_password("a")
    assert pm.set_password("a") is False
    assert pm.get_password_history() == []


def test_rotation_moves_old_fingerprint_to_history(pm):
    pm.set_password("a")
    pm.set_password("b")
    pm.set_password("c")
    history = pm.get_password_history()
    assert [h["hash"] for h in history] == [pm.fingerprint("a"), pm.fingerprint("b")]
    assert all(h["timestamp"].endswith("+00:00") for h in history)
    assert pm.get_last_hash() == pm.fingerprint("b")
    assert pm.get_current_hash() == pm.fingerprint("c")


def test_has_password_changed_takes_plaintext(pm):
    pm.set_password("a")
    assert pm.has_password_changed("a") is False
    assert pm.has_password_changed("b") is True


def test_has_password_changed_requires_stored_password(pm):
    with pytest.raises(RuntimeError, match=f"no password stored for secret {SID}"):
        pm.has_password_changed("a")


# -- per-secret state ----------------------------------------------------------


def test_secrets_are_tracked_independently(pm, state_file):
    pm.set_password("a")
    second = other(state_file)
    assert not second.is_initialized()
    second.set_password("x")
    second.set_password("y")

    assert pm.has_password_changed("a") is False
    assert pm.get_password_history() == []
    assert second.has_password_changed("y") is False
    assert len(second.get_password_history()) == 1


def test_writing_one_secret_preserves_others(pm, state_file):
    pm.set_password("a")
    other(state_file).set_password("x")
    pm.set_password("b")
    secrets = json.load(open(state_file))["secrets"]
    assert set(secrets) == {SID, "200"}
    assert secrets["200"]["current"] == pm.fingerprint("x")


def test_int_and_str_secret_ids_are_the_same(state_file):
    PasswordManager(KEY, 12330, state_file=state_file).set_password("a")
    assert PasswordManager(KEY, " 12330 ", state_file=state_file).has_password_changed("a") is False


@pytest.mark.parametrize("sid", [None, "", "   "])
def test_secret_id_required(sid):
    with pytest.raises(ValueError, match="secret ID"):
        PasswordManager(KEY, sid)


# -- robustness ----------------------------------------------------------------


def test_fingerprint_depends_on_key(state_file):
    a = PasswordManager(b"a" * 32, SID, state_file=state_file)
    b = PasswordManager(b"b" * 32, SID, state_file=state_file)
    assert a.fingerprint("pw") != b.fingerprint("pw")


def test_state_persists_across_instances(pm, state_file):
    pm.set_password("a")
    assert PasswordManager(KEY, SID, state_file=state_file).has_password_changed("a") is False


def test_corrupt_state_file_raises(pm, state_file):
    with open(state_file, "w") as f:
        f.write("not json")
    with pytest.raises(StateFileError):
        pm.get_current_hash()


@pytest.mark.parametrize("content", [
    [1, 2],
    {"current": "abc", "history": []},  # single-secret format from a6c971f
])
def test_wrong_shape_state_file_raises(pm, state_file, content):
    with open(state_file, "w") as f:
        json.dump(content, f)
    with pytest.raises(StateFileError, match="not a valid state file"):
        pm.get_current_hash()


def test_malformed_secret_entry_raises(pm, state_file):
    with open(state_file, "w") as f:
        json.dump({"secrets": {SID: "oops"}}, f)
    with pytest.raises(StateFileError, match="malformed"):
        pm.get_current_hash()


def test_failed_write_leaves_no_temp_file(pm, state_file, mocker):
    mocker.patch("PasswordManager.json.dump", side_effect=OSError("disk full"))
    with pytest.raises(OSError):
        pm.set_password("a")
    assert os.listdir(os.path.dirname(state_file)) == []


def test_relative_state_file_resolves_next_to_module():
    import PasswordManager as module

    pm = PasswordManager(KEY, SID, state_file="x.json")
    assert pm.state_file == os.path.join(module.BASE_DIR, "x.json")


def test_empty_key_rejected():
    with pytest.raises(ValueError):
        PasswordManager(b"", SID)


def test_load_key_accepts_long_enough_key():
    assert load_key({KEY_ENV_VAR: "x" * 32}) == b"x" * 32


@pytest.mark.parametrize("env", [{}, {KEY_ENV_VAR: ""}, {KEY_ENV_VAR: "short"}])
def test_load_key_rejects_missing_or_short(env):
    with pytest.raises(ValueError, match=KEY_ENV_VAR):
        load_key(env)
