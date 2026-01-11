# Password Manager

A simple password tracking utility that stores hashed passwords and maintains change history.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
# No external dependencies required
```

## Features

- SHA-256 password hashing
- Password change detection
- History tracking with timestamps
- Pickle-based persistence

## Usage

```python
from PasswordManager import PasswordManager

pm = PasswordManager()

# Set a new password
pm.set_password("my_secure_password")

# Check if password changed
if pm.has_password_changed(new_hash):
    print("Password has been updated")

# Get password history
history = pm.get_password_history()
```

## Files

- `PasswordManager.py` - Main password manager class
- `set_stored_password.py` - CLI to set passwords
- `check_stored_passwd.py` - CLI to check passwords
- `current_password.pkl` - Stores current hashed password
- `password_history.pkl` - Stores password change history

## API

| Method | Description |
|--------|-------------|
| `set_password(password)` | Hash and store a new password |
| `get_current_password()` | Get current hashed password |
| `get_last_password()` | Get previous hashed password |
| `get_password_history()` | Get full password history with timestamps |
| `has_password_changed(password)` | Check if password differs from current |

## Requirements

- Python 3.x
