import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from flask import Flask, jsonify, request

from backend.auth import authenticate
from backend.attendance_api import attendance_bp


app = Flask(__name__)

# Mobile attendance API
app.register_blueprint(attendance_bp)


@app.get("/api/health")
def health():
    return jsonify({
        "status": "online",
        "service": "AXION AI Attendance API",
        "version": "1.0"
    })


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}

    username = str(
        data.get("username", "")
    ).strip()

    password = str(
        data.get("password", "")
    )

    if not username or not password:
        return jsonify({
            "success": False,
            "error": "Username and password are required."
        }), 400

    success, result = authenticate(
        username,
        password
    )

    if not success:
        return jsonify({
            "success": False,
            "error": result
        }), 401

    return jsonify({
        "success": True,
        **result
    }), 200


@app.get("/")
def home():
    return jsonify({
        "message": "AXION AI API",
        "status": "online"
    })


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

