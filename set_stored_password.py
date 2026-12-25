"""Prompt for a secret's password and store its fingerprint.

The secret ID (digits only) comes from --secret-id or SS_SECRET_ID, and must
match the one check_stored_passwd.py is run with. Each stored password is
recorded in the audit log (PM_AUDIT_LOG, default audit.log).

Exit codes: 0 = stored (or already current), 2 = error.
"""

import argparse
import sys
from getpass import getpass
from pathlib import Path

EXIT_OK = 0
EXIT_ERROR = 2

try:
    from dotenv import load_dotenv

    import pm_cli
    from PasswordManager import (
        PasswordManager,
        StateFileError,
        audit_event,
        audit_log_path,
        load_key,
        state_file_path,
    )
except ImportError as e:
    if __name__ != "__main__":
        raise
    # An uncaught exception would exit 1, not the documented 2.
    print(f"error: {e} (is the virtual environment active?)", file=sys.stderr)
    sys.exit(EXIT_ERROR)

TOOL = "set_stored_password"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    pm_cli.add_secret_id_argument(parser)
    args = parser.parse_args(argv)
    return pm_cli.finish_secret_id(parser, args)


def _run(argv):
    env_file = Path(__file__).with_name(".env")
    load_dotenv(env_file)
    args = parse_args(argv)
    pm_cli.setup_logging()
    try:
        state_file = state_file_path()
        pm_cli.warn_exposed_files(env_file, state_file,
                                  extra=[(audit_log_path(), "audit log")])
        pm = PasswordManager(load_key(), args.secret_id, state_file=state_file)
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
    except (StateFileError, OSError) as e:
        print(f"error: cannot store password: {e}", file=sys.stderr)
        return EXIT_ERROR

    if changed:
        print(f"new password stored for secret {pm.secret_id}")
        try:
            audit_event(pm.secret_id, "stored", TOOL)
        except OSError as e:
            print(f"warning: cannot write audit log {audit_log_path()}: {e.strerror or e}",
                  file=sys.stderr)
    else:
        print(f"password unchanged; already stored for secret {pm.secret_id}")
    return EXIT_OK


def main(argv=None):
    """Return EXIT_OK or EXIT_ERROR."""
    try:
        return _run(argv)
    except Exception as e:
        print(f"error: {e or type(e).__name__}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
