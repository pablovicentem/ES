"""User store with PBKDF2-SHA256 password hashing (stdlib only)."""
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

ITERATIONS = 600_000
DEFAULT_USERS_FILE = Path(os.environ.get("ESLENS_USERS_FILE", Path(__file__).parent / "data" / "users.json"))
_lock = threading.Lock()


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iterations, salt_hex, hash_hex = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


# Used when the user does not exist so response time doesn't reveal valid usernames.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


class UserStore:
    def __init__(self, path: Path = DEFAULT_USERS_FILE):
        self.path = Path(path)

    def _load(self) -> dict:
        if not self.path.exists():
            return {}
        with self.path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def _save(self, users: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".users-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(users, fh, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def list(self) -> list:
        return sorted(self._load().keys())

    def count(self) -> int:
        return len(self._load())

    def set_password(self, username: str, password: str, create: bool) -> None:
        with _lock:
            users = self._load()
            if create and username in users:
                raise ValueError(f"El usuario '{username}' ya existe")
            if not create and username not in users:
                raise ValueError(f"El usuario '{username}' no existe")
            entry = users.get(username, {"created": int(time.time())})
            entry["hash"] = hash_password(password)
            entry["updated"] = int(time.time())
            users[username] = entry
            self._save(users)

    def delete(self, username: str) -> None:
        with _lock:
            users = self._load()
            if username not in users:
                raise ValueError(f"El usuario '{username}' no existe")
            del users[username]
            self._save(users)

    def authenticate(self, username: str, password: str) -> bool:
        entry = self._load().get(username)
        if entry is None:
            verify_password(password, _DUMMY_HASH)
            return False
        return verify_password(password, entry["hash"])
