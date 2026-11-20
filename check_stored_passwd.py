"""Fetch a secret from Delinea Secret Server and report whether its password
differs from the stored fingerprint.

Configuration comes from .env (see .env.example). The secret ID can be given
with --secret-id or SS_SECRET_ID.

TLS certificates are always verified. For a server with a private CA, set
SS_CA_BUNDLE to the CA certificate (PEM) file.

With --accept, a changed password's fingerprint is stored as the new current
one, so the next run reports it as unchanged. The run that accepts it still
exits 1, so a scheduled job still sees the rotation.

Exit codes: 0 = unchanged, 1 = changed (and accepted, with --accept),
2 = error (including a change that --accept failed to store).
"""

import argparse
import os
import sys
from pathlib import Path

import requests
from delinea.secrets.server import DomainPasswordGrantAuthorizer, SecretServerError
from dotenv import load_dotenv

from PasswordManager import PasswordManager, StateFileError, load_key

EXIT_UNCHANGED = 0
EXIT_CHANGED = 1
EXIT_ERROR = 2

REQUIRED_SS_VARS = ("SS_URL", "SS_USERNAME", "SS_DOMAIN", "SS_PASSWORD")


def ss_config(env=None):
    """Read Secret Server settings from the environment.

    Raises ValueError naming any missing variables, or if SS_CA_BUNDLE is set
    but is not a readable file.
    """
    env = os.environ if env is None else env
    missing = [v for v in REQUIRED_SS_VARS if not env.get(v)]
    if missing:
        raise ValueError(f"missing environment variables: {', '.join(missing)}")
    ca_bundle = env.get("SS_CA_BUNDLE") or None
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise ValueError(f"SS_CA_BUNDLE file not found: {ca_bundle}")
    base_url = env["SS_URL"].rstrip("/")
    return {
        "base_url": base_url,
        "api_url": env.get("SS_API_URL", base_url + "/api/v1").rstrip("/"),
        "username": env["SS_USERNAME"],
        "domain": env["SS_DOMAIN"],
        "password": env["SS_PASSWORD"],
        "ca_bundle": ca_bundle,
    }


def describe(exc):
    """Readable text for an exception.

    SecretServerError keeps its text in ``.message`` (sometimes a Response
    object) and leaves ``str(exc)`` empty.
    """
    text = str(getattr(exc, "message", None) or exc)
    return text or type(exc).__name__


def use_ca_bundle(ca_bundle):
    """Make the Delinea SDK's own requests trust ``ca_bundle``.

    The SDK calls ``requests.get``/``requests.post`` itself (health check and
    token request) with no way to pass ``verify``, but requests honors
    REQUESTS_CA_BUNDLE for those calls.
    """
    if ca_bundle:
        os.environ["REQUESTS_CA_BUNDLE"] = ca_bundle


def get_secret_creds(sid, cfg):
    """Return (username, password) for a secret ID."""
    authorizer = DomainPasswordGrantAuthorizer(
        cfg["base_url"], cfg["username"], cfg["domain"], cfg["password"]
    )
    try:
        headers = authorizer.headers()
    except SecretServerError as e:
        hint = ""
        message = describe(e)
        if "detect server type" in message and not cfg["ca_bundle"]:
            # The SDK's health check swallows TLS errors and reports this instead.
            hint = " (if the server uses a private CA, set SS_CA_BUNDLE)"
        raise RuntimeError(f"Secret Server login failed: {message}{hint}") from e
    resp = requests.get(
        f"{cfg['api_url']}/secrets/{sid}",
        headers=headers,
        timeout=30,
        verify=cfg["ca_bundle"] or True,
    )
    if resp.status_code not in (200, 304):
        raise RuntimeError(f"Secret Server returned HTTP {resp.status_code}")
    items = {x.get("slug"): x.get("itemValue") for x in resp.json().get("items", [])}
    username, password = items.get("username"), items.get("password")
    if not username or not password:
        raise RuntimeError(f"secret {sid} is missing a username or password field")
    return username, password


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--secret-id",
        default=os.environ.get("SS_SECRET_ID"),
        help="Secret Server secret ID (default: $SS_SECRET_ID)",
    )
    parser.add_argument(
        "--accept",
        action="store_true",
        help="if the password changed, store it as the new current password",
    )
    args = parser.parse_args(argv)
    if not args.secret_id:
        parser.error("no secret ID: pass --secret-id or set SS_SECRET_ID")
    return args


def main(argv=None):
    """Return EXIT_UNCHANGED, EXIT_CHANGED, or EXIT_ERROR."""
    load_dotenv(Path(__file__).with_name(".env"))
    args = parse_args(argv)

    try:
        pm = PasswordManager(load_key(), args.secret_id)
        if not pm.is_initialized():
            raise RuntimeError(
                f"no password stored for secret {pm.secret_id}; "
                f"run set_stored_password.py --secret-id {pm.secret_id} first"
            )
        cfg = ss_config()
        use_ca_bundle(cfg["ca_bundle"])
        username, password = get_secret_creds(pm.secret_id, cfg)
        changed = pm.has_password_changed(password)
    except Exception as e:
        # Any failure must exit 2, never fall through to Python's default
        # exit status 1, which would read as "password changed".
        print(f"error: {describe(e)}", file=sys.stderr)
        return EXIT_ERROR

    print(f"secret {pm.secret_id} (user {username}): ", end="")
    if not changed:
        print("password has not changed")
        return EXIT_UNCHANGED

    print("password differs from stored password")
    if args.accept:
        try:
            pm.set_password(password)
        except Exception as e:
            print(
                f"error: change detected but not accepted: {describe(e)}",
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(f"accepted new password for secret {pm.secret_id}")
    return EXIT_CHANGED


if __name__ == "__main__":
    sys.exit(main())
