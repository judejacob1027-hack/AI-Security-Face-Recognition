import ast
import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def test_aes256_gcm_security():
    source = Path("app.py").read_text(encoding="utf-8-sig")
    tree = ast.parse(source)

    functions = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in ("encrypt_data", "decrypt_data")
    ]

    assert len(functions) == 2

    module = ast.Module(body=functions, type_ignores=[])
    ast.fix_missing_locations(module)

    namespace = {
        "AESGCM": AESGCM,
        "secrets": secrets,
        "ENCRYPTION_KEY": AESGCM.generate_key(bit_length=256),
        "MAGIC": b"AISF-ENC-V1",
        "NONCE_SIZE": 12,
    }

    exec(compile(module, "app.py", "exec"), namespace)

    encrypt = namespace["encrypt_data"]
    decrypt = namespace["decrypt_data"]

    original = b"JUDE SECURITY TEST DATA"

    encrypted1 = encrypt(original)
    encrypted2 = encrypt(original)

    assert encrypted1 != original
    assert encrypted1 != encrypted2

    assert decrypt(encrypted1) == original

    tampered = bytearray(encrypted1)
    tampered[-1] ^= 1

    with pytest.raises((InvalidTag, ValueError)):
        decrypt(bytes(tampered))
