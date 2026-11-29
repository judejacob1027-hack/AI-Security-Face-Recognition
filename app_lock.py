import os
import pickle


class FullAppLockError(Exception):
    pass


def is_full_app_locked(secure_dir, read_encrypted_file):
    lock_path = os.path.join(
        secure_dir,
        "full_app_lock.enc"
    )

    if not os.path.exists(lock_path):
        return False

    try:
        data = read_encrypted_file(lock_path)
        lock_data = pickle.loads(data)

        if not isinstance(lock_data, dict):
            raise ValueError("Invalid lock record")

        if type(lock_data.get("locked")) is not bool:
            raise ValueError("Invalid lock status")

        return lock_data["locked"]

    except Exception as error:
        raise FullAppLockError(
            "Cannot verify application lock status. "
            "Access must be denied."
        ) from error
