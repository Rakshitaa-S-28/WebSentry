"""Clean Python fixture that should produce zero Semgrep findings."""
import hashlib
import subprocess


def run_clean(user_id: str, cursor) -> str:
    cursor.execute("SELECT id FROM users WHERE id = ?", (user_id,))
    subprocess.run(["echo", "ok"], shell=False, check=False)
    return hashlib.sha256(user_id.encode("utf-8")).hexdigest()
