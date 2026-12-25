import base64
import hashlib
import hmac
import json
import os
import stat

import pytest

import PasswordManager as module
from PasswordManager import (
    KEY_ENV_VAR,
    KEY_FILE_ENV_VAR,
    KeyMismatchError,
    PasswordManager,
    StateFileError,
    audit_event,
    decode_key,
    load_key,
    permission_warnings,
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
    assert secrets["200"]["current"] == other(state_file).fingerprint("x")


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
    assert not [f for f in os.listdir(os.path.dirname(state_file)) if f.endswith(".tmp")]
    assert not os.path.exists(state_file)


def test_relative_state_file_resolves_next_to_module():
    import PasswordManager as module

    pm = PasswordManager(KEY, SID, state_file="x.json")
    assert pm.state_file == os.path.join(module.BASE_DIR, "x.json")


def test_empty_key_rejected():
    with pytest.raises(ValueError):
        PasswordManager(b"", SID)


HEX_KEY = "0f" * 32  # obviously fake test key  # pragma: allowlist secret


def test_load_key_decodes_hex():
    key = load_key({KEY_ENV_VAR: HEX_KEY})
    assert bytes(key) == bytes.fromhex(HEX_KEY)
    assert key.legacy == HEX_KEY.encode()


def test_load_key_decodes_base64():
    raw = bytes(range(32))
    for text in (base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(),
                 base64.urlsafe_b64encode(raw).decode().rstrip("=")):
        assert bytes(load_key({KEY_ENV_VAR: text})) == raw


@pytest.mark.parametrize("env", [
    {},
    {KEY_ENV_VAR: ""},
    {KEY_ENV_VAR: "short"},
    {KEY_ENV_VAR: "k" * 32},              # old minimum: 32 arbitrary characters
    {KEY_ENV_VAR: "0f" * 16},             # hex, but only 16 bytes
    {KEY_ENV_VAR: base64.b64encode(bytes(31)).decode()},  # base64 of 31 bytes
    {KEY_ENV_VAR: "not base64 at all !!!" * 3},
])
def test_load_key_rejects_missing_short_or_undecodable(env):
    with pytest.raises(ValueError, match=KEY_ENV_VAR) as exc:
        load_key(env)
    if env.get(KEY_ENV_VAR):
        assert env[KEY_ENV_VAR] not in str(exc.value)  # never echo the key


def test_load_key_from_file(tmp_path):
    path = tmp_path / "hmac.key"
    path.write_text(HEX_KEY + "\n")
    path.chmod(0o600)
    assert bytes(load_key({KEY_FILE_ENV_VAR: str(path)})) == bytes.fromhex(HEX_KEY)


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620])
def test_load_key_file_must_be_private(tmp_path, mode):
    path = tmp_path / "hmac.key"
    path.write_text(HEX_KEY)
    path.chmod(mode)
    with pytest.raises(ValueError, match="chmod 600"):
        load_key({KEY_FILE_ENV_VAR: str(path)})


def test_load_key_file_missing(tmp_path):
    with pytest.raises(ValueError, match=KEY_FILE_ENV_VAR):
        load_key({KEY_FILE_ENV_VAR: str(tmp_path / "nope")})


def test_load_key_file_not_regular(tmp_path):
    with pytest.raises(ValueError, match="regular file|cannot open"):
        load_key({KEY_FILE_ENV_VAR: str(tmp_path)})


def test_load_key_file_symlink_refused(tmp_path):
    real = tmp_path / "real.key"
    real.write_text(HEX_KEY)
    real.chmod(0o600)
    link = tmp_path / "link.key"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="cannot open"):
        load_key({KEY_FILE_ENV_VAR: str(link)})


def test_load_key_file_bad_contents(tmp_path):
    path = tmp_path / "hmac.key"
    path.write_text("short")
    path.chmod(0o600)
    with pytest.raises(ValueError, match=KEY_FILE_ENV_VAR):
        load_key({KEY_FILE_ENV_VAR: str(path)})


def test_load_key_both_sources_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="only one"):
        load_key({KEY_FILE_ENV_VAR: str(tmp_path / "k"), KEY_ENV_VAR: HEX_KEY})


def test_decode_key_strips_whitespace():
    assert bytes(decode_key("  " + HEX_KEY + "\n")) == bytes.fromhex(HEX_KEY)


# -- fingerprint scheme 2 --------------------------------------------------------


def test_fingerprint_binds_secret_id(state_file):
    a = PasswordManager(KEY, "1", state_file=state_file)
    b = PasswordManager(KEY, "2", state_file=state_file)
    assert a.fingerprint("pw") != b.fingerprint("pw")
    expected = hmac.new(KEY, b"1\x00pw", hashlib.sha256).hexdigest()
    assert a.fingerprint("pw") == expected


def test_secret_id_cannot_contain_nul():
    with pytest.raises(ValueError, match="NUL"):
        PasswordManager(KEY, "1\x002")


def test_new_state_has_version_and_scheme(pm, state_file):
    pm.set_password("a")
    state = json.load(open(state_file))
    assert state["version"] == module.STATE_VERSION == 2
    assert state["secrets"][SID]["scheme"] == 2
    pm.set_password("b")
    history = json.load(open(state_file))["secrets"][SID]["history"]
    assert history[0]["scheme"] == 2


def test_hmac_key_object_uses_decoded_key(state_file):
    key = decode_key(HEX_KEY)
    pm = PasswordManager(key, SID, state_file=state_file)
    expected = hmac.new(bytes.fromhex(HEX_KEY), SID.encode() + b"\x00pw", hashlib.sha256)
    assert pm.fingerprint("pw") == expected.hexdigest()


# -- migration from version 1 state ----------------------------------------------


def write_v1_state(state_file, key_text, passwords):
    """A state file exactly as the previous release wrote it."""
    secrets = {
        sid: {
            "current": hmac.new(key_text.encode(), pw.encode(), hashlib.sha256).hexdigest(),
            "history": [],
        }
        for sid, pw in passwords.items()
    }
    with open(state_file, "w") as f:
        json.dump({"secrets": secrets}, f)


def test_v1_entry_matches_and_is_upgraded_on_check(state_file):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw", "200": "other"})
    pm = PasswordManager(decode_key(HEX_KEY), SID, state_file=state_file)
    assert pm.needs_upgrade()
    assert pm.has_password_changed("old-pw") is False
    assert not pm.needs_upgrade()
    state = json.load(open(state_file))
    assert state["version"] == 2
    assert state["secrets"][SID] == {"scheme": 2, "current": pm.fingerprint("old-pw"),
                                     "history": []}
    # Untouched secrets stay legacy until they are checked themselves
    assert "scheme" not in state["secrets"]["200"]
    assert PasswordManager(decode_key(HEX_KEY), "200",
                           state_file=state_file).has_password_changed("other") is False
    assert json.load(open(state_file))["secrets"]["200"]["scheme"] == 2


def test_v1_entry_detects_a_change_without_upgrading(state_file):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    pm = PasswordManager(decode_key(HEX_KEY), SID, state_file=state_file)
    before = open(state_file).read()
    assert pm.has_password_changed("rotated") is True
    assert open(state_file).read() == before
    assert pm.needs_upgrade()


def test_v1_entry_accepting_a_change_moves_legacy_hash_to_history(state_file):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    pm = PasswordManager(decode_key(HEX_KEY), SID, state_file=state_file)
    legacy = pm.get_current_hash()
    assert pm.set_password("rotated") is True
    entry = json.load(open(state_file))["secrets"][SID]
    assert entry["scheme"] == 2
    assert entry["current"] == pm.fingerprint("rotated")
    assert entry["history"][0]["hash"] == legacy
    assert entry["history"][0]["scheme"] == 1


def test_v1_entry_set_same_password_upgrades_and_reports_unchanged(state_file):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    pm = PasswordManager(decode_key(HEX_KEY), SID, state_file=state_file)
    assert pm.set_password("old-pw") is False
    assert not pm.needs_upgrade()
    assert pm.get_password_history() == []


def test_v1_upgrade_failure_still_answers_unchanged(state_file, mocker, caplog):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    pm = PasswordManager(decode_key(HEX_KEY), SID, state_file=state_file)
    mocker.patch.object(PasswordManager, "_write_all", side_effect=OSError("read-only"))
    assert pm.has_password_changed("old-pw") is False
    assert "could not upgrade" in caplog.text
    assert pm.needs_upgrade()


def test_v1_with_wrong_key_reads_as_changed(state_file):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    pm = PasswordManager(decode_key("1e" * 32), SID, state_file=state_file)
    assert pm.has_password_changed("old-pw") is True


def test_unknown_state_version_rejected(pm, state_file):
    with open(state_file, "w") as f:
        json.dump({"version": 99, "secrets": {}}, f)
    with pytest.raises(StateFileError, match="version"):
        pm.get_current_hash()


def test_unknown_entry_scheme_rejected(pm, state_file):
    with open(state_file, "w") as f:
        json.dump({"version": 2, "secrets": {SID: {"scheme": 7, "current": "x",
                                                    "history": []}}}, f)
    with pytest.raises(StateFileError, match="scheme"):
        pm.get_current_hash()


# -- locking and durability ------------------------------------------------------


def test_writes_take_an_exclusive_lock(pm, mocker):
    flock = mocker.spy(module.fcntl, "flock")
    pm.set_password("a")
    assert flock.call_args.args[1] == module.fcntl.LOCK_EX
    assert stat.S_IMODE(os.stat(pm.lock_file).st_mode) == 0o600


def test_lock_is_exclusive_across_handles(pm):
    import fcntl

    pm.set_password("a")
    with pm._locked():
        fd = os.open(pm.lock_file, os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def test_concurrent_writers_do_not_lose_updates(state_file):
    import multiprocessing

    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=_set_in_child, args=(state_file, str(i))) for i in range(8)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    assert set(json.load(open(state_file))["secrets"]) == {str(i) for i in range(8)}


def _set_in_child(state_file, sid):
    PasswordManager(KEY, sid, state_file=state_file).set_password("pw")


def test_write_fsyncs_file_and_directory(pm, mocker):
    fsync = mocker.spy(module.os, "fsync")
    pm.set_password("a")
    assert fsync.call_count >= 2


def test_fsync_dir_tolerates_errors(tmp_path, mocker):
    mocker.patch.object(module.os, "fsync", side_effect=OSError("nope"))
    module._fsync_dir(str(tmp_path))
    module._fsync_dir(str(tmp_path / "missing"))


# -- permissions -----------------------------------------------------------------


def test_permission_warnings_for_files(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    f.chmod(0o600)
    assert permission_warnings(str(f), "thing") == []
    f.chmod(0o644)
    [w] = permission_warnings(str(f), "thing")
    assert "chmod 600" in w and "0644" in w
    assert permission_warnings(str(tmp_path / "missing"), "thing") == []


def test_permission_warnings_for_directories(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    d.chmod(0o755)
    assert permission_warnings(str(d), "dir", directory=True) == []
    d.chmod(0o777)
    assert "go-w" in permission_warnings(str(d), "dir", directory=True)[0]
    d.chmod(0o1777)  # sticky, like /tmp
    assert permission_warnings(str(d), "dir", directory=True) == []
    d.chmod(0o755)


def test_state_file_path_env(monkeypatch, tmp_path):
    monkeypatch.setenv(module.STATE_FILE_ENV_VAR, str(tmp_path / "s.json"))
    assert module.state_file_path() == str(tmp_path / "s.json")
    assert module.state_file_path({}) == os.path.join(module.BASE_DIR, "password_state.json")


# -- audit log -------------------------------------------------------------------


def test_audit_event_appends_json_lines_0600(tmp_path):
    path = str(tmp_path / "audit.log")
    audit_event("12", "accepted", "tool-a", path=path)
    audit_event("13", "changed", "tool-b", path=path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    lines = [json.loads(line) for line in open(path)]
    assert [(r["secret_id"], r["event"], r["tool"]) for r in lines] == [
        ("12", "accepted", "tool-a"), ("13", "changed", "tool-b")]
    assert set(lines[0]) == {"time", "user", "host", "tool", "secret_id", "event"}
    assert lines[0]["time"].endswith("+00:00")


def test_audit_event_default_path(monkeypatch, tmp_path):
    monkeypatch.setenv(module.AUDIT_LOG_ENV_VAR, str(tmp_path / "a.log"))
    audit_event("1", "stored", "t")
    assert os.path.exists(tmp_path / "a.log")


def test_audit_event_refuses_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("")
    link = tmp_path / "audit.log"
    link.symlink_to(target)
    with pytest.raises(OSError):
        audit_event("1", "stored", "t", path=str(link))


def test_current_user_falls_back_to_uid(mocker):
    mocker.patch.object(module.getpass, "getuser", side_effect=OSError("no user"))
    assert module._current_user() == str(os.getuid())


# -- key check value -------------------------------------------------------------

WRONG_KEY = b"w" * 32


def drop_key_check(state_file):
    """Make the file look like it was written before key_check existed."""
    state = json.load(open(state_file))
    del state["key_check"]
    with open(state_file, "w") as f:
        json.dump(state, f)


def test_wrong_key_is_an_error_and_changes_nothing(pm, state_file):
    pm.set_password("a")
    before = open(state_file).read()
    wrong = PasswordManager(WRONG_KEY, SID, state_file=state_file)
    for call in (wrong.is_initialized, lambda: wrong.has_password_changed("a"),
                 lambda: wrong.set_password("a")):
        with pytest.raises(KeyMismatchError, match="different HMAC key"):
            call()
    assert open(state_file).read() == before


def test_key_check_added_on_first_match(pm, state_file):
    pm.set_password("a")
    drop_key_check(state_file)
    assert pm.has_password_changed("b") is True
    assert "key_check" not in json.load(open(state_file))
    assert pm.has_password_changed("a") is False
    assert json.load(open(state_file))["key_check"] == pm._key_check()
    assert pm.get_password_history() == []


def test_key_check_not_added_by_an_unproven_key(pm, state_file):
    pm.set_password("a")
    drop_key_check(state_file)
    PasswordManager(WRONG_KEY, SID, state_file=state_file).set_password("a")
    assert "key_check" not in json.load(open(state_file))


# -- malformed state and key files -----------------------------------------------


@pytest.mark.parametrize("content", [
    b'{"version": 2, "secrets": {"100": {"history": []}}}',
    b'{"version": 2, "secrets": {"100": {"current": 5, "history": []}}}',
    b'{"version": 2, "secrets": {"100": {"current": "xyz", "history": []}}}',
    b'{"version": 2, "key_check": null, "secrets": {}}',
    b"\xff\xfe",
])
def test_malformed_state_raises_state_file_error(pm, state_file, content):
    with open(state_file, "wb") as f:
        f.write(content)
    with pytest.raises(StateFileError):
        pm.set_password("a")


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_v1_entry_matches_with_key_moved_to_a_file(state_file, tmp_path, newline):
    write_v1_state(state_file, HEX_KEY, {SID: "old-pw"})
    path = tmp_path / "hmac.key"
    path.write_bytes((HEX_KEY + newline).encode())
    path.chmod(0o600)
    pm = PasswordManager(load_key({KEY_FILE_ENV_VAR: str(path)}), SID, state_file=state_file)
    assert pm.has_password_changed("old-pw") is False
