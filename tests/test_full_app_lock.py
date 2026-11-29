import os
import pickle
from app_lock import FullAppLockError, is_full_app_locked


def test_full_app_lock_states_in_temp_dir(tmp_path):
    assert is_full_app_locked(str(tmp_path), lambda p: b"") is False

    lock_path = tmp_path / "full_app_lock.enc"
    lock_path.write_bytes(
        pickle.dumps({"locked": True, "reason": "ADMIN_LOCKOUT"})
    )
    assert is_full_app_locked(str(tmp_path), lambda p: open(p, "rb").read()) is True

    lock_path.write_bytes(
        pickle.dumps({"locked": False, "reason": "ADMIN_LOCKOUT"})
    )
    assert is_full_app_locked(str(tmp_path), lambda p: open(p, "rb").read()) is False


def test_full_app_lock_denies_on_invalid_payload(tmp_path):
    lock_path = tmp_path / "full_app_lock.enc"
    lock_path.write_bytes(b"not-a-valid-pickle")

    try:
        is_full_app_locked(str(tmp_path), lambda p: open(p, "rb").read())
        assert False, "Expected FullAppLockError"
    except FullAppLockError:
        assert os.path.exists(lock_path)
