"""Shared command-line helpers for check_stored_passwd.py and set_stored_password.py."""

import argparse
import logging
import os
import re
import sys

from PasswordManager import permission_warnings

SECRET_ID_RE = re.compile(r"[0-9]+")


def secret_id(value):
    """argparse type: a Secret Server secret ID, digits only (ASCII 0-9).

    Leading zeros are dropped so "012" and "12" are the same secret.
    """
    value = (value or "").strip()
    if not SECRET_ID_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("secret ID must be a number (digits 0-9 only)")
    return value.lstrip("0") or "0"


def add_secret_id_argument(parser, multiple=False):
    """Add --secret-id; with ``multiple`` it takes several IDs and may be repeated."""
    if multiple:
        parser.add_argument(
            "--secret-id",
            nargs="+",
            action="extend",
            metavar="ID",
            help="Secret Server secret IDs, digits only (default: $SS_SECRET_ID)",
        )
    else:
        parser.add_argument(
            "--secret-id",
            metavar="ID",
            help="Secret Server secret ID, digits only (default: $SS_SECRET_ID)",
        )


def finish_secret_id(parser, args, multiple=False):
    """Apply the SS_SECRET_ID default and validate.

    ``args.secret_id`` becomes a string or, with ``multiple`` (which must match
    add_secret_id_argument), a list without duplicates.
    """
    given = args.secret_id
    if given is None:
        given = os.environ.get("SS_SECRET_ID")
        if given and multiple:
            given = [given]
    if not given:
        parser.error("no secret ID: pass --secret-id or set SS_SECRET_ID")
    try:
        if multiple:
            args.secret_id = list(dict.fromkeys(secret_id(v) for v in given))
        else:
            args.secret_id = secret_id(given)
    except argparse.ArgumentTypeError as e:
        parser.error(f"--secret-id/SS_SECRET_ID: {e}")
    return args


def setup_logging(verbose=False):
    """Library log messages (e.g. scheme upgrades) go to stderr."""
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )


def warn_exposed_files(env_file, state_file, extra=()):
    """Print a warning for each sensitive path readable by group/others.

    Warnings only: refusing would silently stop a scheduled check. Returns
    the warnings printed.
    """
    warnings = []
    warnings += permission_warnings(str(env_file), ".env")
    warnings += permission_warnings(state_file, "state file")
    warnings += permission_warnings(os.path.dirname(state_file), "state directory",
                                    directory=True)
    for path, what in extra:
        warnings += permission_warnings(path, what)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    return warnings
