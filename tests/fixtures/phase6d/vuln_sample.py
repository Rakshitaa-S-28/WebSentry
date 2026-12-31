"""Synthetic vulnerable Python fixture for Stage 6D Semgrep testing.
NEVER execute this file.
"""
import hashlib
import subprocess


def run_demo(user_cmd: str, user_id: str, cursor) -> None:
    subprocess.run(user_cmd, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    _digest = hashlib.md5(user_id.encode("utf-8")).hexdigest()
    _dummy_key = "sk-TESTDUMMYFAKEKEY1234567890ABCDEFGH"
    _ = (_digest, _dummy_key)
