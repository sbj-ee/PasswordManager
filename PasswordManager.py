"""Track a password's fingerprint so a later rotation can be detected.

Only an HMAC-SHA256 fingerprint of the password is ever stored, keyed with a
secret that lives outside the state file (``PASSWORD_HMAC_KEY``). Without the
key, the stored fingerprints cannot be brute-forced back to passwords.

State is a single JSON file:

    {
      "current": "<hex fingerprint>" | null,
      "history": [{"hash": "<hex fingerprint>", "timestamp": "<ISO 8601>"}, ...]
    }

``history`` holds previous fingerprints, oldest first, each stamped with the
time it was replaced.
"""

import hashlib
import hmac
import json
import os
import tempfile
from datetime import datetime, timezone

# Relative state-file paths resolve against this module's directory, not the
# caller's working directory, so the scripts behave the same from anywhere.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STATE_FILE = "password_state.json"
KEY_ENV_VAR = "PASSWORD_HMAC_KEY"
MIN_KEY_LENGTH = 32


class StateFileError(Exception):
    """The state file exists but cannot be read or parsed."""


def load_key(env=None):
    """Return the HMAC key from ``PASSWORD_HMAC_KEY`` as bytes.

    Raises ValueError if it is missing or shorter than MIN_KEY_LENGTH.
    """
    env = os.environ if env is None else env
    key = env.get(KEY_ENV_VAR, "")
    if len(key) < MIN_KEY_LENGTH:
        raise ValueError(
            f"{KEY_ENV_VAR} must be set to at least {MIN_KEY_LENGTH} characters. "
            "Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
        )
    return key.encode()


class PasswordManager:
    def __init__(self, key, state_file=DEFAULT_STATE_FILE):
        if not key:
            raise ValueError("an HMAC key is required")
        self._key = key if isinstance(key, bytes) else key.encode()
        self.state_file = os.path.join(BASE_DIR, state_file)

    # -- storage -----------------------------------------------------------

    def _load(self):
        if not os.path.exists(self.state_file):
            return {"current": None, "history": []}
        try:
            with open(self.state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            raise StateFileError(f"cannot read {self.state_file}: {e}") from e
        if not isinstance(state, dict) or not isinstance(state.get("history"), list):
            raise StateFileError(f"{self.state_file} is not a valid state file")
        return state

    def _save(self, state):
        """Write state atomically with owner-only permissions."""
        directory = os.path.dirname(self.state_file)
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2)
                f.write("\n")
            os.replace(tmp_path, self.state_file)
        except BaseException:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

    # -- public API ----------------------------------------------------------

    def fingerprint(self, password):
        """Return the HMAC-SHA256 hex fingerprint of a password."""
        return hmac.new(self._key, password.encode(), hashlib.sha256).hexdigest()

    def is_initialized(self):
        """True once a password has been stored."""
        return self._load()["current"] is not None

    def set_password(self, new_password):
        """Store a new password's fingerprint.

        Returns True if it differed from the current one (the old fingerprint
        moves to history), False if it was already the current password.
        """
        state = self._load()
        new_hash = self.fingerprint(new_password)
        current = state["current"]
        if current is not None and hmac.compare_digest(current, new_hash):
            return False
        if current is not None:
            state["history"].append({
                "hash": current,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
        state["current"] = new_hash
        self._save(state)
        return True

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

        Raises RuntimeError if no password has been stored yet, since there is
        nothing to compare against.
        """
        current = self.get_current_hash()
        if current is None:
            raise RuntimeError("no password stored yet; run set_stored_password.py first")
        return not hmac.compare_digest(current, self.fingerprint(password))
