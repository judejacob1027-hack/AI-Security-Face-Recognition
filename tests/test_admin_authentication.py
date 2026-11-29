import ast
import hashlib
from pathlib import Path
from unittest.mock import Mock

def test_real_admin_authentication():
    source = Path("app.py").read_text(encoding="utf-8-sig")
    tree = ast.parse(source)

    names = {"verify_user_account", "hash_password"}
    functions = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in names
    ]

    assert len(functions) == 2

    module = ast.Module(body=functions, type_ignores=[])
    ast.fix_missing_locations(module)

    password = "TestPassword123!"
    password_hash = hashlib.sha256(password.encode()).hexdigest()

    accounts = {
        "testadmin": {
            "password_hash": password_hash,
            "failed_attempts": 0,
            "locked_until": 0,
            "lock_level": 0,
        }
    }

    save_mock = Mock()
    log_mock = Mock()

    fake_time = Mock()
    fake_time.time.return_value = 1000000

    namespace = {
        "hashlib": hashlib,
        "time": fake_time,
        "load_user_accounts": lambda: accounts,
        "save_user_accounts": save_mock,
        "log_security_event": log_mock,
        "USER_MAX_LOGIN_ATTEMPTS": 2,
        "USER_INITIAL_LOCKOUT": 60,
        "USER_MAX_LOCKOUT": 3600,
    }

    exec(compile(module, "app.py", "exec"), namespace)

    verify = namespace["verify_user_account"]

    # Correct password
    success, result = verify("testadmin", password)
    assert success is True

    # Wrong password
    success, message = verify("testadmin", "WrongPassword")
    assert success is False
    assert accounts["testadmin"]["failed_attempts"] == 1

    # Second failure triggers lockout
    success, message = verify("testadmin", "WrongPassword")
    assert success is False
    assert accounts["testadmin"]["locked_until"] > fake_time.time()

    # Correct password must not bypass lockout
    success, message = verify("testadmin", password)
    assert success is False
    assert "locked" in message.lower()

    # After lockout expires
    fake_time.time.return_value += 61
    success, result = verify("testadmin", password)
    assert success is True

    assert accounts["testadmin"]["failed_attempts"] == 0
    assert accounts["testadmin"]["locked_until"] == 0
    assert log_mock.called
    assert save_mock.called
