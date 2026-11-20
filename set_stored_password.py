"""Prompt for a secret's password and store its fingerprint.

The secret ID comes from --secret-id or SS_SECRET_ID, and must match the one
check_stored_passwd.py is run with.

Exit codes: 0 = stored (or already current), 2 = error.
"""

import argparse
import os
import sys
from getpass import getpass
from pathlib import Path

from dotenv import load_dotenv

from PasswordManager import PasswordManager, StateFileError, load_key

EXIT_OK = 0
EXIT_ERROR = 2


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
    load_dotenv(Path(__file__).with_name(".env"))
    args = parse_args(argv)
    try:
        pm = PasswordManager(load_key(), args.secret_id)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    password = getpass(f"New password to store for secret {pm.secret_id}: ")
    if not password:
        print("error: empty password", file=sys.stderr)
        return EXIT_ERROR
    if getpass("Confirm password: ") != password:
        print("error: passwords do not match", file=sys.stderr)
        return EXIT_ERROR

    try:
        changed = pm.set_password(password)
    except StateFileError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    if changed:
        print(f"new password stored for secret {pm.secret_id}")
    else:
        print(f"password unchanged; already stored for secret {pm.secret_id}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
