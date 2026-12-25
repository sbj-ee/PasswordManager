"""Fetch a secret from Delinea Secret Server and report whether its password
differs from the stored fingerprint.

Configuration comes from .env (see .env.example). The secret ID (digits only)
can be given with --secret-id or SS_SECRET_ID.

SS_URL (and SS_API_URL, if set) must be https:// URLs on the same host and
port. TLS certificates are always verified. For a server with a private CA,
set SS_CA_BUNDLE to the CA certificate (PEM) file; when it is unset, any
inherited REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE is ignored (with a warning) and
the default trust store is used.

With --accept, a changed password's fingerprint is stored as the new current
one, so the next run reports it as unchanged. Detected and accepted changes
are appended to the audit log (PM_AUDIT_LOG, default audit.log).

Exit codes: 0 = unchanged, 1 = changed (not accepted), 2 = error (including
a change that --accept failed to store or audit), 3 = changed and accepted.
"""

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

EXIT_UNCHANGED = 0
EXIT_CHANGED = 1
EXIT_ERROR = 2
EXIT_ACCEPTED = 3

try:
    import requests
    import requests.certs
    from delinea.secrets.server import (
        DomainPasswordGrantAuthorizer,
        SecretServer,
        SecretServerError,
    )
    from dotenv import load_dotenv
    import pm_cli
    from PasswordManager import (
        PasswordManager,
        audit_event,
        audit_log_path,
        load_key,
        state_file_path,
    )
except ImportError as e:
    if __name__ != "__main__":
        raise
    # An uncaught exception would exit 1, which means "password changed".
    print(f"error: {e} (is the virtual environment active?)", file=sys.stderr)
    sys.exit(EXIT_ERROR)

TOOL = "check_stored_passwd"
REQUIRED_SS_VARS = ("SS_URL", "SS_USERNAME", "SS_DOMAIN", "SS_PASSWORD")
INHERITED_CA_VARS = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


def _origin(url, name):
    """(scheme, host, port) of an https URL; ValueError if it isn't one."""
    try:
        parts = urlsplit(url)
        port = parts.port or 443
    except ValueError as e:
        raise ValueError(f"{name} is not a valid URL: {e}") from e
    if parts.scheme.lower() != "https":
        raise ValueError(f"{name} must start with https://")
    if not parts.hostname:
        raise ValueError(f"{name} has no host")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{name} must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError(f"{name} must not contain a query string or fragment")
    return ("https", parts.hostname.lower(), port)


def ss_config(env=None):
    """Read Secret Server settings from the environment.

    Raises ValueError naming any missing variables, if SS_URL/SS_API_URL are
    not https or point at different hosts/ports, or if SS_CA_BUNDLE is set
    but is not a readable file.
    """
    env = os.environ if env is None else env
    missing = [v for v in REQUIRED_SS_VARS if not env.get(v)]
    if missing:
        raise ValueError(f"missing environment variables: {', '.join(missing)}")
    ca_bundle = env.get("SS_CA_BUNDLE") or None
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise ValueError(f"SS_CA_BUNDLE file not found: {ca_bundle}")
    base_url = env["SS_URL"].strip().rstrip("/")
    api_url = (env.get("SS_API_URL") or base_url + "/api/v1").strip().rstrip("/")
    base_origin = _origin(base_url, "SS_URL")
    if _origin(api_url, "SS_API_URL") != base_origin:
        raise ValueError("SS_API_URL must use the same host and port as SS_URL")
    return {
        "base_url": base_url,
        "api_url": api_url,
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


def use_ca_bundle(ca_bundle, environ=None):
    """Pin the trust store used for every request in this process.

    The Delinea SDK calls ``requests.get``/``requests.post`` itself (health
    check and token request) with no way to pass ``verify``, but requests
    honors REQUESTS_CA_BUNDLE (then CURL_CA_BUNDLE) for those calls.

    With ``ca_bundle`` set, REQUESTS_CA_BUNDLE is pointed at it. Without it,
    any inherited REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE is removed (with a
    warning), so a stray variable in the caller's environment can't swap in
    a different set of trusted CAs. Returns the bundle path in use.
    """
    environ = os.environ if environ is None else environ
    if ca_bundle:
        environ["REQUESTS_CA_BUNDLE"] = ca_bundle
        environ.pop("CURL_CA_BUNDLE", None)
        return ca_bundle
    for var in INHERITED_CA_VARS:
        inherited = environ.pop(var, None)
        if inherited:
            print(
                f"warning: ignoring inherited {var}={inherited}; set SS_CA_BUNDLE "
                "to trust a private CA",
                file=sys.stderr,
            )
    return requests.certs.where()


class NoRedirectAuthorizer(DomainPasswordGrantAuthorizer):
    """The SDK's login, but never following a redirect.

    The SDK's own token request follows them, and a 307/308 re-sends the
    body, username and password included, to whatever host it names.
    """

    @staticmethod
    def get_access_grant(token_url, grant_request):
        response = requests.post(token_url, grant_request, timeout=60, allow_redirects=False)
        if 300 <= response.status_code < 400:
            raise SecretServerError(
                f"refusing to follow a redirect (HTTP {response.status_code}) from the "
                f"token endpoint; check SS_URL"
            )
        try:
            return SecretServer.process(response).json()
        except ValueError as e:  # HTTP 200 with an HTML error page
            raise SecretServerError("the token endpoint returned a non-JSON response") from e


def get_secret_creds(sid, cfg):
    """Return (username, password) for a secret ID."""
    authorizer = NoRedirectAuthorizer(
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
        allow_redirects=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Secret Server returned HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError as e:
        raise RuntimeError("Secret Server returned a response that is not JSON") from e
    items = {x.get("slug"): x.get("itemValue") for x in body.get("items", [])}
    username, password = items.get("username"), items.get("password")
    if not username or not password:
        raise RuntimeError(f"secret {sid} is missing a username or password field")
    return username, password


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    pm_cli.add_secret_id_argument(parser)
    parser.add_argument(
        "--accept",
        action="store_true",
        help="if the password changed, store it as the new current password (exit 3)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="also print the secret's username and the CA bundle in use",
    )
    args = parser.parse_args(argv)
    return pm_cli.finish_secret_id(parser, args)


def _audit(sid, event):
    """Append an audit record; returns an error string on failure, else None."""
    try:
        audit_event(sid, event, TOOL)
    except OSError as e:
        return f"cannot write audit log {audit_log_path()}: {e.strerror or e}"
    return None


def _run(argv):
    env_file = Path(__file__).with_name(".env")
    load_dotenv(env_file)
    args = parse_args(argv)
    pm_cli.setup_logging(args.verbose)

    state_file = state_file_path()
    pm_cli.warn_exposed_files(env_file, state_file,
                              extra=[(audit_log_path(), "audit log")])
    pm = PasswordManager(load_key(), args.secret_id, state_file=state_file)
    if not pm.is_initialized():
        raise RuntimeError(
            f"no password stored for secret {pm.secret_id}; "
            f"run set_stored_password.py --secret-id {pm.secret_id} first"
        )
    cfg = ss_config()
    bundle = use_ca_bundle(cfg["ca_bundle"])
    if args.verbose:
        print(f"tls: verifying Secret Server certificate with {bundle}", file=sys.stderr)
    username, password = get_secret_creds(pm.secret_id, cfg)
    changed = pm.has_password_changed(password)

    who = f" (user {username})" if args.verbose else ""
    print(f"secret {pm.secret_id}{who}: ", end="")
    if not changed:
        print("password has not changed")
        return EXIT_UNCHANGED

    print("password differs from stored password")
    if not args.accept:
        problem = _audit(pm.secret_id, "changed")
        if problem:
            print(f"warning: {problem}", file=sys.stderr)
        return EXIT_CHANGED

    try:
        pm.set_password(password)
    except Exception as e:
        print(f"error: change detected but not accepted: {describe(e)}", file=sys.stderr)
        problem = _audit(pm.secret_id, "accept_failed")
        if problem:
            print(f"warning: {problem}", file=sys.stderr)
        return EXIT_ERROR
    print(f"accepted new password for secret {pm.secret_id}")
    problem = _audit(pm.secret_id, "accepted")
    if problem:
        # The change is stored but unrecorded: make the run fail loudly so
        # the scheduler alerts instead of the rotation going unnoticed.
        print(f"error: change accepted but not audited: {problem}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_ACCEPTED


def main(argv=None):
    """Return EXIT_UNCHANGED, EXIT_CHANGED, EXIT_ACCEPTED, or EXIT_ERROR."""
    try:
        return _run(argv)
    except Exception as e:
        # Any failure must exit 2, never fall through to Python's default
        # exit status 1, which would read as "password changed".
        print(f"error: {describe(e)}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
