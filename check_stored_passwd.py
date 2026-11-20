"""Fetch a secret from Delinea Secret Server and report whether its password
differs from the stored fingerprint.

Configuration comes from .env (see .env.example). The secret ID can be given
with --secret-id or SS_SECRET_ID.

Exit codes: 0 = unchanged, 1 = changed, 2 = error.
"""

import argparse
import contextlib
import os
import sys
import warnings
from pathlib import Path

import requests
from delinea.secrets.server import DomainPasswordGrantAuthorizer
from dotenv import load_dotenv
from urllib3.exceptions import InsecureRequestWarning

from PasswordManager import PasswordManager, StateFileError, load_key

EXIT_UNCHANGED = 0
EXIT_CHANGED = 1
EXIT_ERROR = 2

REQUIRED_SS_VARS = ("SS_URL", "SS_USERNAME", "SS_DOMAIN", "SS_PASSWORD")

old_merge_environment_settings = requests.Session.merge_environment_settings


@contextlib.contextmanager
def no_ssl_verification():
    """ Turn off SSL verification because private certificates """
    opened_adapters = set()

    def merge_environment_settings(self, url, proxies, stream, verify, cert):
        # Verification happens only once per connection so we need to close
        # all the opened adapters once we're done. Otherwise, the effects of
        # verify=False persist beyond the end of this context manager.
        opened_adapters.add(self.get_adapter(url))

        settings = old_merge_environment_settings(self, url, proxies, stream, verify, cert)
        settings['verify'] = False

        return settings

    requests.Session.merge_environment_settings = merge_environment_settings

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', InsecureRequestWarning)
            yield
    finally:
        requests.Session.merge_environment_settings = old_merge_environment_settings

        for adapter in opened_adapters:
            try:
                adapter.close()
            except Exception:
                pass


def ss_config(env=None):
    """Read Secret Server settings from the environment.

    Raises ValueError naming any missing variables.
    """
    env = os.environ if env is None else env
    missing = [v for v in REQUIRED_SS_VARS if not env.get(v)]
    if missing:
        raise ValueError(f"missing environment variables: {', '.join(missing)}")
    base_url = env["SS_URL"].rstrip("/")
    return {
        "base_url": base_url,
        "api_url": env.get("SS_API_URL", base_url + "/api/v1").rstrip("/"),
        "username": env["SS_USERNAME"],
        "domain": env["SS_DOMAIN"],
        "password": env["SS_PASSWORD"],
    }


def get_secret_creds(sid, cfg):
    """Return (username, password) for a secret ID."""
    with no_ssl_verification():
        authorizer = DomainPasswordGrantAuthorizer(
            cfg["base_url"], cfg["username"], cfg["domain"], cfg["password"]
        )
        resp = requests.get(
            f"{cfg['api_url']}/secrets/{sid}", headers=authorizer.headers(), timeout=30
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
    args = parser.parse_args(argv)
    if not args.secret_id:
        parser.error("no secret ID: pass --secret-id or set SS_SECRET_ID")
    return args


def main(argv=None):
    """Return EXIT_UNCHANGED, EXIT_CHANGED, or EXIT_ERROR."""
    load_dotenv(Path(__file__).with_name(".env"))
    args = parse_args(argv)

    try:
        pm = PasswordManager(load_key())
        if not pm.is_initialized():
            raise RuntimeError("no password stored yet; run set_stored_password.py first")
        cfg = ss_config()
        username, password = get_secret_creds(args.secret_id, cfg)
        changed = pm.has_password_changed(password)
    except (ValueError, RuntimeError, StateFileError, requests.RequestException) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    print(f"secret {args.secret_id} (user {username}): ", end="")
    if changed:
        print("password differs from stored password")
        return EXIT_CHANGED
    print("password has not changed")
    return EXIT_UNCHANGED


if __name__ == "__main__":
    sys.exit(main())
