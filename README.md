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
HMAC-SHA256 fingerprint is stored, keyed with a secret held in `.env` or a
separate key file, so the state file cannot be brute-forced offline without
that key.

## Installation

Needs Python 3.12 or newer on Linux or macOS.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt        # requirements-dev.txt for tests
```

Every package, including indirect dependencies, is pinned by version and hash,
so `pip` refuses anything that differs from what was tested.

## Configuration

```bash
cp .env.example .env
chmod 600 .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # paste into PASSWORD_HMAC_KEY
```

| Variable | Purpose |
|----------|---------|
| `PASSWORD_HMAC_KEY` | Fingerprint key: 64 hex characters, or base64 of at least 32 bytes. It must match the state file; see [Changing the key](#changing-the-key) |
| `PM_HMAC_KEY_FILE` | Alternative to `PASSWORD_HMAC_KEY`: path to a file holding the key, which must be `chmod 600` (no group/other access) and not a symlink. Set one or the other, not both |
| `PM_STATE_FILE` | State file. Optional; defaults to `password_state.json` next to the code |
| `PM_AUDIT_LOG` | Audit log. Optional; defaults to `audit.log` next to the code |
| `SS_URL` | Secret Server base URL; must be `https://`, e.g. `https://ss.example.com/SecretServer` |
| `SS_USERNAME`, `SS_PASSWORD` | Credentials used to log in to Secret Server |
| `SS_DOMAIN` | Domain of that account. Leave empty for a local account |
| `SS_SECRET_ID` | Default secret ID, digits only, for both scripts (or pass `--secret-id`) |
| `SS_CA_BUNDLE` | CA certificate (PEM) for a server with a private CA. Optional |
| `SS_API_URL` | Optional; defaults to `$SS_URL/api/v1`. Must be `https://` on the same host and port as `SS_URL` |

`.env` is read from the project directory regardless of where you run the
scripts from. Relative `PM_*` paths are relative to the project directory.

Keeping the key in a separate file outside the project directory (for example
`~/.config/passwordmanager/hmac.key`, mode `0600`) means a copy of the project
directory, which holds the state file, doesn't also carry the key that protects
it.

Both scripts warn on stderr if `.env`, the state file, or the audit log is
readable by group/others, or if the state file's directory is writable by
group/others. They warn rather than refuse, so a scheduled check keeps running;
fix the permissions with the `chmod` shown in the warning.

## Usage

```bash
# Record the current password for a secret (prompts twice, input hidden)
python set_stored_password.py --secret-id 12330

# Compare Secret Server's password for that secret against it
python check_stored_passwd.py --secret-id 12330

# Same, but if it changed, store the new password as current
python check_stored_passwd.py --secret-id 12330 --accept

# Also show the secret's username and the CA bundle in use
python check_stored_passwd.py --secret-id 12330 --verbose

# Check several secrets with one login
python check_stored_passwd.py --secret-id 12330 12331 12332

# The password is in a field with a slug other than "password"
python check_stored_passwd.py --secret-id 12330 --field api-key

# Both scripts default to SS_SECRET_ID when --secret-id is omitted
python check_stored_passwd.py
```

Secret IDs must be digits only (`0012` and `12` are the same secret). Each
secret ID has its own stored fingerprint and history, so run
`set_stored_password.py` once for every secret you want to check.

| Exit code | `check_stored_passwd.py` | `set_stored_password.py` |
|-----------|--------------------------|--------------------------|
| 0 | Password unchanged | Stored (or already current) |
| 1 | Password changed, **not** accepted (no `--accept`) | — |
| 2 | Error (config, Secret Server, state file, nothing stored yet, a change `--accept` couldn't store or audit) | Error |
| 3 | Password changed **and accepted** (`--accept`) | — |

With several secrets, each one is checked even if another fails, and the exit
code is the most urgent result: 2, then 1, then 3, then 0. The output has a
line for each secret, so read it to see which ones a code refers to.

Each secret has one stored fingerprint, whichever field it came from, so always
check a given secret with the same `--field`. `--field` applies to every secret
in the run.

Without `--accept`, the check never updates the stored password, and keeps
exiting 1 until you accept the change. Either re-run with `--accept`, or run
`set_stored_password.py` with the new password.

With `--accept`, a detected change is stored straight from Secret Server (the
old fingerprint moves to history), the run exits 3, and the next run exits 0.
A scheduled job therefore sees each rotation exactly once, and can tell it
apart from an unaccepted change:

```bash
#!/bin/sh
# Run from cron: alert once per rotation, and on any failure.
cd /path/to/PasswordManager || exit 2
out=$(mktemp) || exit 2          # private (0600) temp file, removed on exit
trap 'rm -f "$out"' EXIT
.venv/bin/python check_stored_passwd.py --secret-id 12330 --accept > "$out" 2>&1
case $? in
  0) ;;  # unchanged
  3) mail -s "Secret 12330 rotated (accepted)" ops@example.com < "$out" ;;
  1) mail -s "Secret 12330 changed, NOT accepted" ops@example.com < "$out" ;;
  *) mail -s "Secret 12330 check FAILED" ops@example.com < "$out" ;;
esac
```

If the change can't be stored, the run exits 2 and says so. `--accept` never
records a first password for a secret; that still needs
`set_stored_password.py`.

### Audit log

Every detected change (`changed`), accepted change (`accepted`), failed
acceptance (`accept_failed`), and password stored by `set_stored_password.py`
(`stored`) is appended to the audit log as one JSON line:

```json
{"event": "accepted", "host": "ops1", "secret_id": "12330", "time": "2026-11-20T15:04:05+00:00", "tool": "check_stored_passwd", "user": "svc_cron"}
```

The log is created with `0600` permissions and only ever appended to. It never
contains a password or a fingerprint. Unchanged checks are not logged. If an
accepted change can't be written to the audit log, the run exits 2 so the
rotation still raises an alert.

### TLS

Certificates are always verified, and `SS_URL`/`SS_API_URL` must be
`https://` URLs on the same host and port, so the Secret Server token is never
sent in clear text or to a different host. Redirects from the login and
secret requests are not followed, so neither the Secret Server credentials nor
the token can be forwarded elsewhere. If login reports a redirect, set `SS_URL`
to the server's final address.

If Secret Server uses a certificate from an internal CA, save that CA's
certificate (PEM) and point `SS_CA_BUNDLE` at it. It is applied both to the
script's own request and, via `REQUESTS_CA_BUNDLE`, to the Delinea SDK's
health-check and login requests. When `SS_CA_BUNDLE` is unset, any
`REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE` inherited from the environment is
ignored (with a warning) and the default trust store is used, so a stray
variable can't change which CAs are trusted. `--verbose` prints the bundle
path in use.

If you are unsure which certificate to use, this shows the chain the server
presents:

```bash
openssl s_client -connect secretserver.example.com:443 -showcerts </dev/null
```

A certificate problem typically surfaces as `Unable to detect server type via
health check endpoints`, because the SDK hides the underlying TLS error.

## Library

```python
from PasswordManager import PasswordManager, load_key

pm = PasswordManager(load_key(), "12330")   # key from PM_HMAC_KEY_FILE or PASSWORD_HMAC_KEY

pm.set_password("new password")        # True if it changed
pm.has_password_changed("candidate")   # plaintext in; raises if nothing stored
pm.get_password_history()              # [{"hash": ..., "timestamp": ...}, ...]
```

| Method | Description |
|--------|-------------|
| `set_password(password)` | Store a fingerprint; the previous one moves to history. Returns whether it changed |
| `has_password_changed(password)` | Compare a plaintext password to the stored one |
| `is_initialized()` | Whether a password has been stored for this secret |
| `fingerprint(password)` | HMAC-SHA256 hex fingerprint of `secret_id \|\| 0x00 \|\| password` |
| `needs_upgrade()` | Whether this secret's fingerprint still uses the version 1 scheme |
| `get_current_hash()` / `get_last_hash()` | Current / previous fingerprint |
| `get_password_history()` | Previous fingerprints with UTC replacement times, oldest first |

## Storage

State lives in `password_state.json` next to the code (gitignored), or in
`PM_STATE_FILE`. Writes take an exclusive lock (`<state file>.lock`), so
overlapping runs can't lose each other's updates, and are atomic and
`fsync`ed, with `0600` permissions:

```json
{
  "version": 2,
  "key_check": "<HMAC of a fixed label>",
  "secrets": {
    "12330": {
      "scheme": 2,
      "current": "<fingerprint>",
      "history": [{"hash": "<fingerprint>", "scheme": 2, "timestamp": "2026-11-20T15:04:05+00:00"}]
    }
  }
}
```

Fingerprints are `HMAC-SHA256(key, secret_id || 0x00 || password)`, so the
same password under two secrets has unrelated fingerprints, and a fingerprint
can't be copied from one secret's entry to another's.

### Changing the key

`key_check` identifies the key the state file was written with. If the
configured key doesn't match, both scripts exit 2 and change nothing, instead
of reporting every password as changed. To change the key on purpose, move the
state file aside and re-run `set_stored_password.py` for each secret.

A state file from before `key_check` existed gains one the first time a stored
password matches. Until then a wrong key still looks like a changed password,
so after upgrading run one check **without** `--accept`.

### Upgrading from version 1 state

Version 1 state (no `version` key) used `HMAC(key text, password)`. It is
still read, and each secret is upgraded **automatically** the first time its
stored password is seen again: the old fingerprint is compared and, on a
match, rewritten in the new form. Fingerprints can't be re-keyed without the
password, so secrets are upgraded one by one as they are checked; nothing has
to be re-entered. If the password changed in the meantime, the change is
reported as usual, and accepting it stores the new form (the old fingerprint
moves to history marked `"scheme": 1`).

Upgrade steps:

1. Pull, then `pip install -r requirements.txt` (versions are now pinned).
2. Make sure the key is valid: 64 hex characters (what `secrets.token_hex(32)`
   prints) or base64 of at least 32 bytes. A key that was any other 32+
   character string is now rejected: generate a new one and re-run
   `set_stored_password.py` for each secret.
3. Optionally move the key out of `.env` into a `chmod 600` file and set
   `PM_HMAC_KEY_FILE` instead of `PASSWORD_HMAC_KEY`. The key's value must not
   change, or existing fingerprints stop matching.
4. Check `SS_URL` (and `SS_API_URL`, if set) are `https://` on the same host
   and port, and that secret IDs are digits only.
5. Update scheduled jobs for the new exit codes: `--accept` runs now exit 3
   (not 1) when a change is accepted; 1 now always means "changed, not
   accepted". See the cron example above.
6. `chmod 600 .env password_state.json` if the scripts warn.
7. Run `check_stored_passwd.py` (without `--accept`) once per secret; the state file is upgraded
   in place.

Keep a copy of `password_state.json` from before the upgrade if you might roll
back: the previous code reads a version 2 file, but every upgraded secret
would then look changed.

### Upgrading from the pickle version

Earlier versions stored unsalted SHA-256 hashes in `current_password.pkl` and
`password_history.pkl`. Those can't be converted to HMAC fingerprints, and are
no longer read. After upgrading, set the key, re-run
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
`.env` is needed. CI also runs `ruff check .` and `mypy`.

To change a dependency, edit `requirements.in` or `requirements-dev.in`, then
regenerate the pinned files with [uv](https://docs.astral.sh/uv/):

```bash
uv pip compile --universal --python-version 3.12 --generate-hashes requirements.in -o requirements.txt
uv pip compile --universal --python-version 3.12 --generate-hashes requirements-dev.in -o requirements-dev.txt
```

Add `--upgrade` to move everything to the latest versions.

## Continuous integration

Two GitHub Actions workflows run on every push and pull request to `main`.
Actions are pinned by commit SHA and run with read-only repository access.

| Workflow | File | What it does |
|----------|------|--------------|
| Tests | `.github/workflows/tests.yml` | Runs `pytest` with coverage on Python 3.12, 3.13 and 3.14, and `ruff` and `mypy` |
| Secret Detection | `.github/workflows/detect-secrets.yml` | `gitleaks` (pinned, checksum-verified) scans the full git history; `detect-secrets` 1.5.0 scans the tree and fails on anything not in `.secrets.baseline` |

The same detect-secrets scan runs locally as a pre-commit hook. After cloning,
install it with `pre-commit install`. Fake credentials in test fixtures are
marked with `# pragma: allowlist secret`.
