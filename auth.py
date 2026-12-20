"""
auth.py
User authentication (bcrypt), JWT session tokens, and in-memory Master Vault Key management.
"""

import base64
import os
import secrets
import threading
import time
from typing import Any, Dict, Optional, Tuple

import bcrypt
import jwt

from crypto_engine import derive_key
from database import DATA_DIR, count_admins, create_user, get_user_by_id, get_user_by_username_or_email

SECRET_FILE = os.path.join(DATA_DIR, ".jwt_secret")
ADMIN_ESCROW_FILE = os.path.join(DATA_DIR, ".admin_escrow_key")
TOKEN_TTL_SECONDS = 60 * 60 * 12  # 12 hours

_session_lock = threading.Lock()
# Maps session_id -> {"user_id": int, "master_key": bytes, "expires_at": float}
_active_sessions: Dict[str, Dict[str, Any]] = {}


def _get_jwt_secret() -> str:
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            secret = f.read().strip()
            if secret:
                return secret
    secret = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(secret)
    os.chmod(SECRET_FILE, 0o600)
    return secret


def get_admin_escrow_key() -> bytes:
    """Return the persistent 32-byte server-side Admin Escrow Key for admin recovery."""
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(ADMIN_ESCROW_FILE):
        with open(ADMIN_ESCROW_FILE, "r", encoding="utf-8") as f:
            raw_b64 = f.read().strip()
            if raw_b64:
                key = base64.b64decode(raw_b64)
                if len(key) == 32:
                    return key
    key = os.urandom(32)
    with open(ADMIN_ESCROW_FILE, "w", encoding="utf-8") as f:
        f.write(base64.b64encode(key).decode("ascii"))
    os.chmod(ADMIN_ESCROW_FILE, 0o600)
    return key


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def register_user(username: str, email: str, password: str) -> Tuple[int, str, Dict[str, Any]]:
    username = username.strip()
    email = email.strip().lower()
    if len(username) < 3 or len(username) > 32:
        raise ValueError("Username must be between 3 and 32 characters.")
    if "@" not in email or "." not in email:
        raise ValueError("Please enter a valid email address.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    if get_user_by_username_or_email(username):
        raise ValueError("Username is already taken.")
    if get_user_by_username_or_email(email):
        raise ValueError("Email is already registered.")

    pw_hash = hash_password(password)
    vault_salt_bytes = os.urandom(16)
    vault_salt_b64 = base64.b64encode(vault_salt_bytes).decode("ascii")

    user_id = create_user(username, email, pw_hash, vault_salt_b64, role="user", is_active=1)
    master_key = derive_key(password, vault_salt_bytes, iterations=120_000)
    token = _create_session(user_id, master_key)
    user_info = {"id": user_id, "username": username, "email": email, "role": "user", "is_active": 1}
    return user_id, token, user_info


def admin_create_user(username: str, email: str, password: str, role: str = "user") -> int:
    username = username.strip()
    email = email.strip().lower()
    if role not in ("user", "admin"):
        raise ValueError("Role must be 'user' or 'admin'.")
    if len(username) < 3 or len(username) > 32:
        raise ValueError("Username must be between 3 and 32 characters.")
    if "@" not in email or "." not in email:
        raise ValueError("Please enter a valid email address.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if get_user_by_username_or_email(username):
        raise ValueError("Username is already taken.")
    if get_user_by_username_or_email(email):
        raise ValueError("Email is already registered.")
    pw_hash = hash_password(password)
    vault_salt_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
    return create_user(username, email, pw_hash, vault_salt_b64, role=role, is_active=1)


def ensure_admin_from_env() -> Optional[str]:
    """Optionally bootstrap an admin account from environment variables if no admin exists."""
    if count_admins() > 0:
        return None
    env_user = os.environ.get("AEGIS_ADMIN_USER", "").strip()
    env_email = os.environ.get("AEGIS_ADMIN_EMAIL", "").strip().lower()
    env_pass = os.environ.get("AEGIS_ADMIN_PASSWORD", "")
    if not (env_user and env_email and env_pass):
        return None
    admin_create_user(env_user, env_email, env_pass, role="admin")
    return env_user


def setup_initial_admin(username: str, email: str, password: str) -> Tuple[int, str, Dict[str, Any]]:
    """Create the very first admin account dynamically when no admin exists yet."""
    if count_admins() > 0:
        raise PermissionError("Administrator setup is already complete.")
    username = username.strip()
    email = email.strip().lower()
    user_id = admin_create_user(username, email, password, role="admin")
    user = get_user_by_id(user_id)
    vault_salt_bytes = base64.b64decode(user["vault_salt"])
    master_key = derive_key(password, vault_salt_bytes, iterations=120_000)
    token = _create_session(user_id, master_key)
    user_info = {
        "id": user_id,
        "username": user["username"],
        "email": user["email"],
        "role": "admin",
        "is_active": 1,
    }
    return user_id, token, user_info


def login_user(identifier: str, password: str) -> Tuple[str, Dict[str, Any]]:
    user = get_user_by_username_or_email(identifier.strip())
    if not user or not verify_password(password, user["password_hash"]):
        raise ValueError("Invalid username/email or password.")
    if not user.get("is_active", 1):
        raise ValueError("This account has been suspended by an administrator.")

    vault_salt_bytes = base64.b64decode(user["vault_salt"])
    master_key = derive_key(password, vault_salt_bytes, iterations=120_000)
    token = _create_session(user["id"], master_key)
    user_info = {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user.get("role", "user"),
        "is_active": user.get("is_active", 1),
        "created_at": user["created_at"],
    }
    return token, user_info


def _create_session(user_id: int, master_key: bytes) -> str:
    session_id = secrets.token_urlsafe(24)
    now = time.time()
    expires_at = now + TOKEN_TTL_SECONDS
    with _session_lock:
        _active_sessions[session_id] = {
            "user_id": user_id,
            "master_key": master_key,
            "expires_at": expires_at,
        }
    payload = {
        "sub": str(user_id),
        "sid": session_id,
        "iat": int(now),
        "exp": int(expires_at),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm="HS256")


def authenticate_token(token: str) -> Optional[Tuple[Dict[str, Any], bytes]]:
    if not token:
        return None
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=["HS256"])
        user_id = int(payload["sub"])
        sid = payload["sid"]
    except Exception:
        return None

    with _session_lock:
        sess = _active_sessions.get(sid)
        if not sess or sess["user_id"] != user_id or sess["expires_at"] < time.time():
            _active_sessions.pop(sid, None)
            return None
        master_key = sess["master_key"]

    user = get_user_by_id(user_id)
    if not user or not user.get("is_active", 1):
        return None
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user.get("role", "user"),
        "is_active": user.get("is_active", 1),
        "created_at": user["created_at"],
    }, master_key


def logout_token(token: str) -> None:
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=["HS256"])
        sid = payload.get("sid")
        if sid:
            with _session_lock:
                _active_sessions.pop(sid, None)
    except Exception:
        pass
