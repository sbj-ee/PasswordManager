import pickle
import os
from datetime import datetime
import hashlib

class PasswordManager:
    def __init__(self, current_file='current_password.pkl', history_file='password_history.pkl'):
        self.current_file = current_file
        self.history_file = history_file
        # Initialize files if they don't exist
        if not os.path.exists(current_file):
            with open(current_file, 'wb') as f:
                pickle.dump(None, f)
        if not os.path.exists(history_file):
            with open(history_file, 'wb') as f:
                pickle.dump([], f)

    def _hash_password(self, password):
        """Hash a password using SHA-256."""
        if password is None:
            return None
        return hashlib.sha256(password.encode()).hexdigest()

    def set_password(self, new_password):
        """Set a new password and update history if changed."""
        hashed_new_password = self._hash_password(new_password)
        current = self.get_current_password()

        if current != hashed_new_password:
            # Update history
            history = self.get_password_history()
            if current is not None:  # Don't add None to history
                history.append({
                    'password': current,
                    'timestamp': datetime.now()
                })
            with open(self.history_file, 'wb') as f:
                pickle.dump(history, f)

            # Update current password
            with open(self.current_file, 'wb') as f:
                pickle.dump(hashed_new_password, f)
            return True
        return False

    def get_current_password(self):
        """Get the current hashed password."""
        try:
            with open(self.current_file, 'rb') as f:
                return pickle.load(f)
        except:
            return None

    def get_last_password(self):
        """Get the most recent previous hashed password."""
        history = self.get_password_history()
        return history[-1]['password'] if history else None

    def get_password_history(self):
        """Get the full password history."""
        try:
            with open(self.history_file, 'rb') as f:
                return pickle.load(f)
        except:
            return []

    def has_password_changed(self, password_to_check):
        """Check if the provided password is different from the current one."""
        #hashed_password_to_check = self._hash_password(password_to_check)
        hashed_password_to_check = password_to_check
        return hashed_password_to_check != self.get_current_password()
