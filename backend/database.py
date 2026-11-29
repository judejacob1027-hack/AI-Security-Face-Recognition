import sys
import pickle
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def get_project_root():
    return PROJECT_ROOT


def get_secure_data_path():
    return PROJECT_ROOT / "secure_data"


def get_user_accounts_path():
    return get_secure_data_path() / "user_accounts.pkl.enc"


def account_storage_exists():
    return get_user_accounts_path().exists()


def storage_status():
    return {
        "secure_data_exists": get_secure_data_path().exists(),
        "user_accounts_exists": account_storage_exists()
    }


def load_accounts_read_only():
    """
    Read existing AXION AI accounts using the application's
    existing AES-256-GCM encryption functions.

    This function never writes or modifies account data.
    """

    if not account_storage_exists():
        return {}

    try:
        import app

        encrypted_data = get_user_accounts_path().read_bytes()

        decrypted_data = app.decrypt_data(
            encrypted_data
        )

        accounts = pickle.loads(
            decrypted_data
        )

        if isinstance(accounts, dict):
            return accounts

    except Exception as error:
        print(
            "Backend account read error:",
            error
        )

    return {}


def public_account(account):
    """
    Return only information safe for an API response.
    Sensitive authentication fields are excluded.
    """

    if not isinstance(account, dict):
        return {}

    return {
        "username": account.get("username"),
        "role": account.get("role"),
        "created_at": account.get("created_at")
    }


def get_public_accounts():
    accounts = load_accounts_read_only()

    return {
        key: public_account(account)
        for key, account in accounts.items()
    }
