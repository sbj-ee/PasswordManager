"""
This will retrieve the password from the Delinea Secret Server, then compare
the hashed password to the stored hashed password.

pip install python-tss-sdk
"""

import sys
from PasswordManager import PasswordManager
from delinea.secrets.server import DomainPasswordGrantAuthorizer
from settings import ss_auth, ss_url, ss_api, ss_api2
from urllib3.exceptions import InsecureRequestWarning
import contextlib
import requests
import warnings
from getpass import getpass

old_merge_environment_settings = requests.Session.merge_environment_settings

def get_secret_creds(sid):
    """ get the username and password for a secret ID """
    with no_ssl_verification():
        authorizer = DomainPasswordGrantAuthorizer(*ss_auth)
        resp = requests.get(ss_api + '/secrets/' + sid, headers=authorizer.headers())
        if resp.status_code not in (200,304):
            raise Exception(f"Error retrieving secret. {resp.status_code} {resp}")
        password = [ x['itemValue'] for x in resp.json()['items'] if x['slug'] == 'password' ]
        username = [ x['itemValue'] for x in resp.json()['items'] if x['slug'] == 'username' ]
        return( username, password )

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
            except:
                pass


def get_secret_creds(sid):
    """ get the username and password for a secret ID """
    with no_ssl_verification():
        authorizer = DomainPasswordGrantAuthorizer(*ss_auth)
        resp = requests.get(ss_api + '/secrets/' + sid, headers=authorizer.headers())
        if resp.status_code not in (200,304):
            raise Exception(f"Error retrieving secret. {resp.status_code} {resp}")
        password = [ x['itemValue'] for x in resp.json()['items'] if x['slug'] == 'password' ]
        username = [ x['itemValue'] for x in resp.json()['items'] if x['slug'] == 'username' ]
        return( username, password )

def main():
    pm = PasswordManager()
    username, password = get_secret_creds('12330')
    o4324_current_password = pm.get_current_password()

    print(f"ss_user={username[0]} : ss_passwd={password[0]}")

    if not pm.has_password_changed(pm._hash_password(password[0])):
        print("password has not changed")
        print(f"ss_password hash is: {pm._hash_password(password[0])}")
        print(f"stored password is:  {pm.get_current_password()}")
        sys.exit()
    else:
        print("ss password differs from stored password")
        print(f"ss_password hash is: {pm._hash_password(password[0])}")
        print(f"stored password is:  {pm.get_current_password()}")


if __name__ == "__main__":
    main()
