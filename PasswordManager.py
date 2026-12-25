"""Track password fingerprints per secret so a later rotation can be detected.

Only an HMAC-SHA256 fingerprint of each password is ever stored, keyed with a
secret that lives outside the state file (``PM_HMAC_KEY_FILE`` or
``PASSWORD_HMAC_KEY``). Without the key, the stored fingerprints cannot be
brute-forced back to passwords.

Fingerprints (scheme 2) bind the secret ID as well as the password::

    HMAC-SHA256(key, secret_id || 0x00 || password)

so the same password stored under two secrets gets unrelated fingerprints.

State is a single JSON file holding one entry per secret ID:

    {
      "version": 2,
      "key_check": "<HMAC of a fixed label>",
      "secrets": {
        "<secret id>": {
          "scheme": 2,
          "current": "<hex fingerprint>",
          "history": [{"hash": "<hex>", "scheme": 2, "timestamp": "<ISO 8601>"}, ...]
        }
      }
    }

``history`` holds previous fingerprints, oldest first, each stamped with the
time it was replaced. ``key_check`` identifies the key the file was written
with, so a wrong key is an error rather than looking like a changed password.
Files from before it existed gain one the first time a stored password matches
(which proves the key is right).

Version 1 state files (no ``version``/``scheme`` keys, fingerprints computed
as ``HMAC(raw key text, password)``) are still read. A legacy entry is
upgraded to scheme 2 the first time the stored password is seen again (by
``has_password_changed`` or ``set_password``): the legacy fingerprint is
compared, and on a match the entry is rewritten with the new fingerprint.
Fingerprints cannot be re-keyed without the plaintext, so there is no bulk
migration.
"""

import base64
import binascii
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import stat
import tempfile
from datetime import datetime, timezone

log = logging.getLogger("PasswordManager")

# Relative paths resolve against this module's directory, not the caller's
# working directory, so the scripts behave the same from anywhere.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STATE_FILE = "password_state.json"
STATE_FILE_ENV_VAR = "PM_STATE_FILE"
KEY_ENV_VAR = "PASSWORD_HMAC_KEY"
KEY_FILE_ENV_VAR = "PM_HMAC_KEY_FILE"
MIN_KEY_BYTES = 32
# Kept for backward compatibility with callers that imported it.
MIN_KEY_LENGTH = MIN_KEY_BYTES

STATE_VERSION = 2
SCHEME_LEGACY = 1
SCHEME_CURRENT = 2

# Fingerprint messages always contain a NUL, so this label can't collide with one.
KEY_CHECK_LABEL = b"PasswordManager key check"
FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")

KEY_HELP = (
    "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
)


class StateFileError(Exception):
    """The state file exists but cannot be read or parsed."""


class KeyMismatchError(StateFileError):
    """The state file was written with a different HMAC key."""


def _is_fingerprint(value):
    return isinstance(value, str) and FINGERPRINT_RE.fullmatch(value) is not None


class HmacKey(bytes):
    """A decoded HMAC key that remembers the raw text it was decoded from.

    Version 1 fingerprints were keyed with the raw text's bytes, so the raw
    form is kept (as ``legacy``) only to recognise and upgrade those entries.
    """

    def __new__(cls, key, legacy=None):
        obj = super().__new__(cls, key)
        obj.legacy = bytes(key) if legacy is None else bytes(legacy)
        return obj


HEX_KEY_RE = re.compile(r"(?:[0-9a-fA-F]{2}){%d,}" % MIN_KEY_BYTES)


def decode_key(text, source=KEY_ENV_VAR):
    """Decode key text: hex (64+ characters) or base64 of at least 32 bytes.

    Returns an HmacKey; raises ValueError (never echoing the key) otherwise.
    """
    raw = text
    text = text.strip()
    if HEX_KEY_RE.fullmatch(text):
        key = bytes.fromhex(text)
    else:
        key = None
        padded = text + "=" * (-len(text) % 4)  # secrets.token_urlsafe() omits padding
        for altchars in (None, b"-_"):
            try:
                key = base64.b64decode(padded, altchars=altchars, validate=True)
                break
            except (binascii.Error, ValueError):
                continue
    if key is None or len(key) < MIN_KEY_BYTES:
        raise ValueError(
            f"{source} must be at least 64 hex characters, or base64 encoding at "
            f"least {MIN_KEY_BYTES} bytes. {KEY_HELP}"
        )
    return HmacKey(key, legacy=raw.encode())


def load_key(env=None):
    """Return the HMAC key as an HmacKey.

    The key comes from the file named by ``PM_HMAC_KEY_FILE`` (which must be
    a regular file not readable or writable by group/others) or, failing
    that, from ``PASSWORD_HMAC_KEY``. Setting both is an error, to avoid
    silently using the wrong one. Raises ValueError on any problem.
    """
    env = os.environ if env is None else env
    key_file = env.get(KEY_FILE_ENV_VAR, "")
    key_text = env.get(KEY_ENV_VAR, "")
    if key_file and key_text:
        raise ValueError(f"set only one of {KEY_FILE_ENV_VAR} and {KEY_ENV_VAR}")
    if key_file:
        path = resolve_path(key_file)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as e:
            raise ValueError(f"cannot open {KEY_FILE_ENV_VAR} {path}: {e.strerror}") from e
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"{KEY_FILE_ENV_VAR} {path} is not a regular file")
            if st.st_mode & 0o077:
                raise ValueError(
                    f"{KEY_FILE_ENV_VAR} {path} is accessible by group/others "
                    f"(mode {stat.S_IMODE(st.st_mode):04o}); run: chmod 600 {path}"
                )
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                fd = None
                text = f.read()
        finally:
            if fd is not None:
                os.close(fd)
        # Version 1 fingerprints are keyed with the raw text, so the newline an
        # editor or echo adds must not become part of it.
        return decode_key(text.rstrip("\r\n"), source=KEY_FILE_ENV_VAR)
    if not key_text:
        raise ValueError(f"set {KEY_FILE_ENV_VAR} or {KEY_ENV_VAR}. {KEY_HELP}")
    return decode_key(key_text, source=KEY_ENV_VAR)


def resolve_path(path):
    """Resolve ``path`` against BASE_DIR when it is relative."""
    return os.path.join(BASE_DIR, os.path.expanduser(path))


def state_file_path(env=None):
    """The state file: ``$PM_STATE_FILE`` or password_state.json next to the code."""
    env = os.environ if env is None else env
    return resolve_path(env.get(STATE_FILE_ENV_VAR) or DEFAULT_STATE_FILE)


def permission_warnings(path, what, directory=False):
    """Return warnings if ``path`` is exposed to group/others (empty if fine or missing).

    Files: warn if readable or writable by group/others.
    Directories: warn if writable by group/others (someone could swap files).
    """
    try:
        st = os.stat(path)
    except OSError:
        return []
    mode = stat.S_IMODE(st.st_mode)
    if directory:
        if mode & 0o022 and not mode & stat.S_ISVTX:
            return [f"{what} {path} is writable by group/others (mode {mode:04o}); "
                    f"run: chmod go-w {path}"]
        return []
    if mode & 0o077:
        return [f"{what} {path} is accessible by group/others (mode {mode:04o}); "
                f"run: chmod 600 {path}"]
    return []


def _fsync_dir(directory):
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class PasswordManager:
    """Fingerprint store for one secret ID within a shared state file."""

    def __init__(self, key, secret_id, state_file=DEFAULT_STATE_FILE):
        if not key:
            raise ValueError("an HMAC key is required")
        secret_id = str(secret_id).strip() if secret_id is not None else ""
        if not secret_id:
            raise ValueError("a secret ID is required")
        if "\x00" in secret_id:
            raise ValueError("a secret ID cannot contain NUL")
        if isinstance(key, HmacKey):
            self._key, self._legacy_key = bytes(key), key.legacy
        else:
            raw = key if isinstance(key, bytes) else key.encode()
            self._key = self._legacy_key = raw
        self.secret_id = secret_id
        self.state_file = resolve_path(state_file)
        self.lock_file = self.state_file + ".lock"

    # -- storage -----------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self):
        """Hold an exclusive lock on the state file's lock file."""
        fd = os.open(self.lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)  # releases the lock

    def _load_all(self):
        if not os.path.exists(self.state_file):
            return {"version": STATE_VERSION, "secrets": {}}
        try:
            with open(self.state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError) as e:  # ValueError: bad JSON or bad UTF-8
            raise StateFileError(f"cannot read {self.state_file}: {e}") from e
        if not isinstance(state, dict) or not isinstance(state.get("secrets"), dict):
            raise StateFileError(f"{self.state_file} is not a valid state file")
        version = state.get("version", 1)
        if version not in (1, STATE_VERSION):
            raise StateFileError(
                f"{self.state_file} has state version {version!r}; this code "
                f"understands up to {STATE_VERSION}"
            )
        if "key_check" in state:
            if not _is_fingerprint(state["key_check"]):
                raise StateFileError(f"{self.state_file} has a malformed key_check")
            if not hmac.compare_digest(state["key_check"], self._key_check()):
                raise KeyMismatchError(
                    f"{self.state_file} was written with a different HMAC key. Restore "
                    f"the original key or, if you changed it on purpose, move the state "
                    f"file aside and re-run set_stored_password.py for each secret"
                )
        return state

    def _load(self, state=None):
        """This secret's entry (a fresh empty one if it has none yet)."""
        state = self._load_all() if state is None else state
        entry = state["secrets"].get(self.secret_id)
        if entry is None:
            return {"scheme": SCHEME_CURRENT, "current": None, "history": []}
        if not isinstance(entry, dict) or not isinstance(entry.get("history"), list):
            raise StateFileError(
                f"{self.state_file}: entry for secret {self.secret_id} is malformed"
            )
        scheme = entry.get("scheme", SCHEME_LEGACY)
        if scheme not in (SCHEME_LEGACY, SCHEME_CURRENT):
            raise StateFileError(
                f"{self.state_file}: entry for secret {self.secret_id} has "
                f"unknown fingerprint scheme {scheme!r}"
            )
        if "current" not in entry or not (
            entry["current"] is None or _is_fingerprint(entry["current"])
        ):
            raise StateFileError(
                f"{self.state_file}: entry for secret {self.secret_id} has a missing "
                f"or malformed current fingerprint"
            )
        entry["scheme"] = scheme
        return entry

    def _write_all(self, state):
        """Write the whole state atomically with owner-only permissions.

        Caller must hold the lock.
        """
        state["version"] = STATE_VERSION
        directory = os.path.dirname(self.state_file)
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.state_file)
        except BaseException:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
        _fsync_dir(directory)

    # -- fingerprints --------------------------------------------------------

    def _key_check(self):
        """A value identifying the key without revealing it."""
        return hmac.new(self._key, KEY_CHECK_LABEL, hashlib.sha256).hexdigest()

    def fingerprint(self, password):
        """Return the scheme-2 HMAC-SHA256 hex fingerprint of a password."""
        message = self.secret_id.encode() + b"\x00" + password.encode()
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def legacy_fingerprint(self, password):
        """The version-1 fingerprint (raw key text, password only)."""
        return hmac.new(self._legacy_key, password.encode(), hashlib.sha256).hexdigest()

    def _matches(self, entry, password):
        current = entry["current"]
        if current is None:
            return False
        if entry["scheme"] == SCHEME_LEGACY:
            return hmac.compare_digest(current, self.legacy_fingerprint(password))
        return hmac.compare_digest(current, self.fingerprint(password))

    # -- public API ----------------------------------------------------------

    def is_initialized(self):
        """True once a password has been stored for this secret."""
        return self._load()["current"] is not None

    def needs_upgrade(self):
        """True if this secret's stored fingerprint uses the legacy scheme."""
        entry = self._load()
        return entry["current"] is not None and entry["scheme"] == SCHEME_LEGACY

    def set_password(self, new_password):
        """Store a new password's fingerprint for this secret.

        Returns True if it differed from the current one (the old fingerprint
        moves to history), False if it was already the current password (a
        legacy entry is upgraded to the current scheme in that case).

        The key check value is added if missing, but only to an empty state
        file or on a match: otherwise nothing shows this is the right key.
        """
        with self._locked():
            state = self._load_all()
            entry = self._load(state)
            matched = self._matches(entry, new_password)
            if matched:
                if entry["scheme"] == SCHEME_CURRENT and "key_check" in state:
                    return False
                changed = False
            else:
                changed = True
                if entry["current"] is not None:
                    entry["history"].append({
                        "hash": entry["current"],
                        "scheme": entry["scheme"],
                        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    })
            if matched or not state["secrets"]:
                state["key_check"] = self._key_check()
            entry["current"] = self.fingerprint(new_password)
            entry["scheme"] = SCHEME_CURRENT
            state["secrets"][self.secret_id] = entry
            self._write_all(state)
            return changed

    def get_current_hash(self):
        """The current fingerprint, or None if nothing is stored."""
        return self._load()["current"]

    def get_last_hash(self):
        """The most recent previous fingerprint, or None."""
        history = self._load()["history"]
        return history[-1]["hash"] if history else None

    def get_password_history(self):
        """Previous fingerprints with replacement timestamps, oldest first."""
        return self._load()["history"]

    def has_password_changed(self, password):
        """True if ``password`` (plaintext) differs from the stored one.

        Raises RuntimeError if no password has been stored for this secret,
        since there is nothing to compare against. If the stored entry uses
        the legacy scheme and matches, it is upgraded in place, and a missing
        key check value is added; a failure to write either is logged and does
        not change the answer.
        """
        state = self._load_all()
        entry = self._load(state)
        if entry["current"] is None:
            raise RuntimeError(
                f"no password stored for secret {self.secret_id}; "
                f"run set_stored_password.py --secret-id {self.secret_id} first"
            )
        if not self._matches(entry, password):
            return True
        if entry["scheme"] == SCHEME_LEGACY or "key_check" not in state:
            try:
                self.set_password(password)
                log.info("upgraded stored state for secret %s", self.secret_id)
            except (OSError, StateFileError) as e:
                log.warning("could not upgrade stored state for secret %s: %s",
                            self.secret_id, e)
        return False


# -- audit log -------------------------------------------------------------

AUDIT_LOG_ENV_VAR = "PM_AUDIT_LOG"
DEFAULT_AUDIT_LOG = "audit.log"


def audit_log_path(env=None):
    """The audit log: ``$PM_AUDIT_LOG`` or audit.log next to the code."""
    env = os.environ if env is None else env
    return resolve_path(env.get(AUDIT_LOG_ENV_VAR) or DEFAULT_AUDIT_LOG)


def _current_user():
    try:
        return getpass.getuser()
    except Exception:  # no login name in some cron/container setups
        return str(os.getuid())


def audit_event(secret_id, event, tool, path=None):
    """Append one JSON line to the audit log (created 0600, append-only).

    Records UTC time, local user, host, tool, secret ID and event name. It
    never records a password or a fingerprint. Raises OSError on failure.
    """
    path = audit_log_path() if path is None else path
    record = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user": _current_user(),
        "host": socket.gethostname(),
        "tool": tool,
        "secret_id": str(secret_id),
        "event": event,
    }
    line = (json.dumps(record, sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record
