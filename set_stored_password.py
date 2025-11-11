"""This will prompt for a new password to store, then store the hashed password."""

import sys
from PasswordManager import PasswordManager
from getpass import getpass

def main():
    pm = PasswordManager()
    new_stored_password = getpass("New password to store: ")
    pm.set_password(new_stored_password)
    print("new password stored")

if __name__ == "__main__":
    main()
