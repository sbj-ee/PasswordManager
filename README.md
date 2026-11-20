# Password Manager

[![Tests](https://github.com/sbj-ee/PasswordManager/actions/workflows/tests.yml/badge.svg)](https://github.com/sbj-ee/PasswordManager/actions/workflows/tests.yml)
[![Secret Detection](https://github.com/sbj-ee/PasswordManager/actions/workflows/detect-secrets.yml/badge.svg)](https://github.com/sbj-ee/PasswordManager/actions/workflows/detect-secrets.yml)

Detects when a service account's password has been rotated in Delinea Secret
Server.

You record the known password once. Afterwards, `check_stored_passwd.py` fetches
the secret from Secret Server, compares it to what you recorded, and reports
(by output and exit code) whether it has changed.

The plaintext password is never written to disk or printed. Only an
HMAC-SHA256 fingerprint is stored, keyed with a secret held in `.env`, so the
state file cannot be brute-forced offline without that key.

## Installation

```bash
/Library/Frameworks/Python.framework/Versions/3.14/bin/python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt        # add -dev for tests
```

## Configuration

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # paste into PASSWORD_HMAC_KEY
```

| Variable | Purpose |
|----------|---------|
| `PASSWORD_HMAC_KEY` | Fingerprint key, at least 32 characters. Changing it invalidates stored fingerprints |
| `SS_URL` | Secret Server base URL, e.g. `https://ss.example.com/SecretServer` |
| `SS_USERNAME`, `SS_DOMAIN`, `SS_PASSWORD` | Credentials used to log in to Secret Server |
| `SS_SECRET_ID` | Secret to check (or pass `--secret-id`) |
| `SS_API_URL` | Optional; defaults to `$SS_URL/api/v1` |

`.env` is read from the project directory regardless of where you run the
scripts from.

## Usage

```bash
# Record the current password (prompts twice, input hidden)
python set_stored_password.py

# Compare Secret Server's password against it
python check_stored_passwd.py                 # uses SS_SECRET_ID
python check_stored_passwd.py --secret-id 12330
```

| Exit code | `check_stored_passwd.py` | `set_stored_password.py` |
|-----------|--------------------------|--------------------------|
| 0 | Password unchanged | Stored (or already current) |
| 1 | Password changed | — |
| 2 | Error (config, Secret Server, state file, nothing stored yet) | Error |

The check never updates the stored password. When it reports a change, run
`set_stored_password.py` with the new password to accept it.

Secret Server is queried with TLS verification disabled, because the internal
server uses a private certificate.

## Library

```python
from PasswordManager import PasswordManager, load_key

pm = PasswordManager(load_key())       # key from PASSWORD_HMAC_KEY

pm.set_password("new password")        # True if it changed
pm.has_password_changed("candidate")   # plaintext in; raises if nothing stored
pm.get_password_history()              # [{"hash": ..., "timestamp": ...}, ...]
```

| Method | Description |
|--------|-------------|
| `set_password(password)` | Store a fingerprint; the previous one moves to history. Returns whether it changed |
| `has_password_changed(password)` | Compare a plaintext password to the stored one |
| `is_initialized()` | Whether a password has been stored |
| `fingerprint(password)` | HMAC-SHA256 hex fingerprint |
| `get_current_hash()` / `get_last_hash()` | Current / previous fingerprint |
| `get_password_history()` | Previous fingerprints with UTC replacement times, oldest first |

## Storage

State lives in `password_state.json` next to the code (gitignored), written
atomically with `0600` permissions:

```json
{
  "current": "<fingerprint>",
  "history": [{"hash": "<fingerprint>", "timestamp": "2026-11-20T15:04:05+00:00"}]
}
```

### Upgrading from the pickle version

Earlier versions stored unsalted SHA-256 hashes in `current_password.pkl` and
`password_history.pkl`. Those can't be converted to HMAC fingerprints, and are
no longer read. After upgrading, set `PASSWORD_HMAC_KEY`, re-run
`set_stored_password.py`, then delete the old `.pkl` files.

Configuration moved from `settings.py` to `.env`. Copy the values across:
`ss_auth` was `(SS_URL, SS_USERNAME, SS_DOMAIN, SS_PASSWORD)`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

Tests use temporary state files and mock Secret Server; no network access or
`.env` is needed.

## Continuous integration

Two GitHub Actions workflows run on every push and pull request to `main`:

| Workflow | File | What it does |
|----------|------|--------------|
| Tests | `.github/workflows/tests.yml` | Installs `requirements-dev.txt` on Python 3.14 and runs `pytest -v` |
| Secret Detection | `.github/workflows/detect-secrets.yml` | Scans the repo with detect-secrets and fails on anything not in `.secrets.baseline` |

The same secret scan runs locally as a pre-commit hook. After cloning, install it
with `pre-commit install`. Fake credentials in test fixtures are marked with
`# pragma: allowlist secret`.
