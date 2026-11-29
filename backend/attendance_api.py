from flask import Blueprint, jsonify, request

from .auth import verify_access_token, public_identity
from .database import load_accounts_read_only


attendance_bp = Blueprint(
    "attendance",
    __name__,
    url_prefix="/api/attendance"
)


def get_bearer_token():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    return header[7:].strip()


def require_auth():
    token = get_bearer_token()

    if not token:
        return None, (
            jsonify({
                "error": "Authentication required."
            }),
            401
        )

    valid, result = verify_access_token(token)

    if not valid:
        return None, (
            jsonify({
                "error": result
            }),
            401
        )

    return result, None


@attendance_bp.post("/mark")
def mark_mobile_attendance():
    payload, error = require_auth()

    if error:
        return error

    username = payload.get("sub")

    if not username:
        return jsonify({
            "error": "Invalid authentication identity."
        }), 401

    import app

    accounts = load_accounts_read_only()

    account = accounts.get(
        username.lower()
    )

    if not account:
        return jsonify({
            "error": "User account not found."
        }), 404

    if account.get("role") != "USER":
        return jsonify({
            "error": "Only USER accounts can mark mobile attendance."
        }), 403

    marked = app.mark_attendance(username)

    if not marked:
        return jsonify({
            "success": False,
            "message": "Attendance already marked today."
        }), 409

    return jsonify({
        "success": True,
        "message": "Attendance marked successfully.",
        "username": username
    }), 201


@attendance_bp.get("/history")
def attendance_history():
    payload, error = require_auth()

    if error:
        return error

    username = payload.get("sub")

    import app

    rows = app.read_attendance_rows()

    if not rows:
        return jsonify({
            "username": username,
            "attendance": []
        })

    records = []

    for row in rows[1:]:
        if len(row) >= 3:
            if row[0].lower() == username.lower():
                records.append({
                    "date": row[1],
                    "time": row[2]
                })

    return jsonify({
        "username": username,
        "attendance": records
    })


@attendance_bp.get("/me")
def current_identity():
    payload, error = require_auth()

    if error:
        return error

    return jsonify(
        public_identity(payload)
    )

