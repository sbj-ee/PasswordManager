"""Prompt for a password and store its fingerprint.

Exit codes: 0 = stored (or already current), 2 = error.
"""

import sys
from getpass import getpass
from pathlib import Path

from dotenv import load_dotenv

from PasswordManager import PasswordManager, StateFileError, load_key

EXIT_OK = 0
EXIT_ERROR = 2


def main():
    load_dotenv(Path(__file__).with_name(".env"))
    try:
        pm = PasswordManager(load_key())
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    password = getpass("New password to store: ")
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

    print("new password stored" if changed else "password unchanged; already stored")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
