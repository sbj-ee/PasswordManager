# Password Manager

[![Tests](https://github.com/sbj-ee/PasswordManager/actions/workflows/tests.yml/badge.svg)](https://github.com/sbj-ee/PasswordManager/actions/workflows/tests.yml)
[![Secret Detection](https://github.com/sbj-ee/PasswordManager/actions/workflows/detect-secrets.yml/badge.svg)](https://github.com/sbj-ee/PasswordManager/actions/workflows/detect-secrets.yml)

Detects when a service account's password has been rotated in Delinea Secret
Server.

You record the known password once per secret. Afterwards,
`check_stored_passwd.py` fetches the secret from Secret Server, compares it to
what you recorded for that secret, and reports (by output and exit code)
whether it has changed. Any number of secrets can be tracked side by side.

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
| `SS_SECRET_ID` | Default secret for both scripts (or pass `--secret-id`) |
| `SS_CA_BUNDLE` | CA certificate (PEM) for a server with a private CA. Optional |
| `SS_API_URL` | Optional; defaults to `$SS_URL/api/v1` |

`.env` is read from the project directory regardless of where you run the
scripts from.

## Usage

```bash
# Record the current password for a secret (prompts twice, input hidden)
python set_stored_password.py --secret-id 12330

# Compare Secret Server's password for that secret against it
python check_stored_passwd.py --secret-id 12330

# Same, but if it changed, store the new password as current
python check_stored_passwd.py --secret-id 12330 --accept

# Both scripts default to SS_SECRET_ID when --secret-id is omitted
python check_stored_passwd.py
```

Each secret ID has its own stored fingerprint and history, so run
`set_stored_password.py` once for every secret you want to check.

| Exit code | `check_stored_passwd.py` | `set_stored_password.py` |
|-----------|--------------------------|--------------------------|
| 0 | Password unchanged | Stored (or already current) |
| 1 | Password changed (and, with `--accept`, stored) | — |
| 2 | Error (config, Secret Server, state file, nothing stored yet) | Error |

Without `--accept`, the check never updates the stored password, and keeps
exiting 1 until you accept the change. Either re-run with `--accept`, or run
`set_stored_password.py` with the new password.

With `--accept`, a detected change is stored straight from Secret Server (the
old fingerprint moves to history), so the next run exits 0. The run that
accepts still exits 1, so a scheduled job sees each rotation exactly once:

```bash
#!/bin/sh
# Run from cron: alert once per rotation, and on any failure.
cd /path/to/PasswordManager || exit 2
.venv/bin/python check_stored_passwd.py --secret-id 12330 --accept > /tmp/pwcheck.out 2>&1
case $? in
  0) ;;  # unchanged
  1) mail -s "Secret 12330 rotated" ops@example.com < /tmp/pwcheck.out ;;
  *) mail -s "Secret 12330 check FAILED" ops@example.com < /tmp/pwcheck.out ;;
esac
```

If the change can't be stored, the run exits 2 and says so. `--accept` never
records a first password for a secret; that still needs
`set_stored_password.py`.

### TLS

Certificates are always verified. If Secret Server uses a certificate from an
internal CA, save that CA's certificate (PEM) and point `SS_CA_BUNDLE` at it.
It is applied both to the script's own request and, via `REQUESTS_CA_BUNDLE`,
to the Delinea SDK's health-check and login requests. If you are unsure which
certificate to use, this shows the chain the server presents:

```bash
openssl s_client -connect secretserver.example.com:443 -showcerts </dev/null
```

A certificate problem typically surfaces as `Unable to detect server type via
health check endpoints`, because the SDK hides the underlying TLS error.

## Library

```python
from PasswordManager import PasswordManager, load_key

pm = PasswordManager(load_key(), "12330")   # key from PASSWORD_HMAC_KEY; one secret ID

pm.set_password("new password")        # True if it changed
pm.has_password_changed("candidate")   # plaintext in; raises if nothing stored
pm.get_password_history()              # [{"hash": ..., "timestamp": ...}, ...]
```

| Method | Description |
|--------|-------------|
| `set_password(password)` | Store a fingerprint; the previous one moves to history. Returns whether it changed |
| `has_password_changed(password)` | Compare a plaintext password to the stored one |
| `is_initialized()` | Whether a password has been stored for this secret |
| `fingerprint(password)` | HMAC-SHA256 hex fingerprint |
| `get_current_hash()` / `get_last_hash()` | Current / previous fingerprint |
| `get_password_history()` | Previous fingerprints with UTC replacement times, oldest first |

## Storage

State lives in `password_state.json` next to the code (gitignored), written
atomically with `0600` permissions:

```json
{
  "secrets": {
    "12330": {
      "current": "<fingerprint>",
      "history": [{"hash": "<fingerprint>", "timestamp": "2026-11-20T15:04:05+00:00"}]
    }
  }
}
```

### Upgrading from the pickle version

Earlier versions stored unsalted SHA-256 hashes in `current_password.pkl` and
`password_history.pkl`. Those can't be converted to HMAC fingerprints, and are
no longer read. After upgrading, set `PASSWORD_HMAC_KEY`, re-run
`set_stored_password.py`, then delete the old `.pkl` files.

Configuration moved from `settings.py` to `.env`. Copy the values across:
`ss_auth` was `(SS_URL, SS_USERNAME, SS_DOMAIN, SS_PASSWORD)`. The old version
skipped TLS verification entirely; you may now need `SS_CA_BUNDLE`.

A `password_state.json` from the brief single-secret version (top-level
`current`/`history` keys) is rejected as invalid. Delete it and re-run
`set_stored_password.py --secret-id <id>`.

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
