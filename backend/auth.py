import sys
import secrets
from datetime import datetime, timedelta, timezone

import jwt

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


JWT_ALGORITHM = "HS256"
TOKEN_LIFETIME_MINUTES = 30

# Development secret only.
# Before real deployment, move this to an environment variable.
JWT_SECRET = secrets.token_urlsafe(48)


def authenticate(username, password):
    """
    Authenticate against the existing AXION AI account system.
    """

    import app

    success, result = app.verify_user_account(
        username,
        password
    )

    if not success:
        return False, result

    account = result

    token = create_access_token(
        account.get("username"),
        account.get("role", "USER")
    )

    return True, {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": TOKEN_LIFETIME_MINUTES * 60,
        "username": account.get("username"),
        "role": account.get("role", "USER")
    }


def create_access_token(username, role):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(
            minutes=TOKEN_LIFETIME_MINUTES
        ),
        "jti": secrets.token_hex(16)
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


def verify_access_token(token):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        return True, payload

    except jwt.ExpiredSignatureError:
        return False, "Token expired."

    except jwt.InvalidTokenError:
        return False, "Invalid token."


def public_identity(payload):
    return {
        "username": payload.get("sub"),
        "role": payload.get("role")
    }
