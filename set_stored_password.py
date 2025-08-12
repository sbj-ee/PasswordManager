from PasswordManager import PasswordManager
from getpass import getpass


def main():
    pm = PasswordManager()
    result = pm.set_password(getpass("Plain Password: "))
    print(f"result was: {result}")


if __name__ == "__main__":
    main()
