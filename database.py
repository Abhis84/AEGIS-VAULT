"""
database.py
SQLite persistence layer for users, encrypted vault items, key safe, and audit logs.
"""

import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DATA_DIR, "aes_vault.db")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                vault_salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS key_safe (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'general',
                encrypted_key TEXT NOT NULL,
                admin_encrypted_key TEXT DEFAULT '',
                fingerprint TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                data_type TEXT NOT NULL,
                original_filename TEXT DEFAULT '',
                mime_type TEXT DEFAULT 'application/octet-stream',
                original_size INTEGER NOT NULL,
                encrypted_size INTEGER NOT NULL,
                encrypted_blob BLOB NOT NULL,
                key_safe_id INTEGER REFERENCES key_safe(id) ON DELETE SET NULL,
                key_fingerprint TEXT DEFAULT '',
                tags TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                details TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        # Safe schema migrations for existing databases
        user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "role" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        if "is_active" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")

        key_cols = {r["name"] for r in conn.execute("PRAGMA table_info(key_safe)").fetchall()}
        if "admin_encrypted_key" not in key_cols:
            conn.execute("ALTER TABLE key_safe ADD COLUMN admin_encrypted_key TEXT DEFAULT ''")

        conn.commit()
    finally:
        conn.close()


# ---- Users ----

def create_user(
    username: str,
    email: str,
    password_hash: str,
    vault_salt: str,
    role: str = "user",
    is_active: int = 1,
) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, email, password_hash, vault_salt, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (username, email, password_hash, vault_salt, role, is_active, utc_now()),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_user_by_username_or_email(identifier: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (identifier, identifier),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


# ---- Key Safe ----

def create_key_entry(
    user_id: int,
    label: str,
    category: str,
    encrypted_key: str,
    fingerprint: str,
    notes: str = "",
    admin_encrypted_key: str = "",
) -> int:
    now = utc_now()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO key_safe (user_id, label, category, encrypted_key, admin_encrypted_key, fingerprint, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, label, category, encrypted_key, admin_encrypted_key, fingerprint, notes, now, now),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_key_entries(user_id: int) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT k.id, k.label, k.category, k.fingerprint, k.notes, k.created_at, k.updated_at,
                   (SELECT COUNT(*) FROM vault_items v WHERE v.key_safe_id = k.id) AS linked_items
            FROM key_safe k
            WHERE k.user_id = ?
            ORDER BY k.id DESC
            """,
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_key_entry(user_id: int, key_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM key_safe WHERE id = ? AND user_id = ?",
            (key_id, user_id),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_key_entry(user_id: int, key_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute(
            "DELETE FROM key_safe WHERE id = ? AND user_id = ?",
            (key_id, user_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---- Vault Items ----

def create_vault_item(
    user_id: int,
    title: str,
    data_type: str,
    original_filename: str,
    mime_type: str,
    original_size: int,
    encrypted_blob: bytes,
    key_safe_id: Optional[int],
    key_fingerprint: str,
    tags: str = "",
) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO vault_items (
                user_id, title, data_type, original_filename, mime_type,
                original_size, encrypted_size, encrypted_blob,
                key_safe_id, key_fingerprint, tags, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                title,
                data_type,
                original_filename,
                mime_type,
                original_size,
                len(encrypted_blob),
                encrypted_blob,
                key_safe_id,
                key_fingerprint,
                tags,
                utc_now(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_vault_items(user_id: int, data_type: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        if data_type and data_type != "all":
            rows = conn.execute(
                """
                SELECT v.id, v.title, v.data_type, v.original_filename, v.mime_type,
                       v.original_size, v.encrypted_size, v.key_safe_id, v.key_fingerprint,
                       v.tags, v.created_at, k.label AS key_label
                FROM vault_items v
                LEFT JOIN key_safe k ON v.key_safe_id = k.id
                WHERE v.user_id = ? AND v.data_type = ?
                ORDER BY v.id DESC
                """,
                (user_id, data_type),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT v.id, v.title, v.data_type, v.original_filename, v.mime_type,
                       v.original_size, v.encrypted_size, v.key_safe_id, v.key_fingerprint,
                       v.tags, v.created_at, k.label AS key_label
                FROM vault_items v
                LEFT JOIN key_safe k ON v.key_safe_id = k.id
                WHERE v.user_id = ?
                ORDER BY v.id DESC
                """,
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_vault_item(user_id: int, item_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT v.*, k.label AS key_label
            FROM vault_items v
            LEFT JOIN key_safe k ON v.key_safe_id = k.id
            WHERE v.id = ? AND v.user_id = ?
            """,
            (item_id, user_id),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_vault_item(user_id: int, item_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute(
            "DELETE FROM vault_items WHERE id = ? AND user_id = ?",
            (item_id, user_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---- Audit Logs ----

def add_audit_log(user_id: int, action: str, target: str = "", details: str = "") -> None:
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO audit_logs (user_id, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, action, target, details, utc_now()),
        )
        conn.commit()
    finally:
        conn.close()


def list_audit_logs(user_id: int, limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT id, action, target, details, created_at FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_user_stats(user_id: int) -> Dict[str, Any]:
    conn = get_conn()
    try:
        vault_row = conn.execute(
            "SELECT COUNT(*) AS total_items, COALESCE(SUM(original_size), 0) AS total_orig_bytes, COALESCE(SUM(encrypted_size), 0) AS total_enc_bytes FROM vault_items WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        key_row = conn.execute(
            "SELECT COUNT(*) AS total_keys FROM key_safe WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        type_rows = conn.execute(
            "SELECT data_type, COUNT(*) AS count FROM vault_items WHERE user_id = ? GROUP BY data_type",
            (user_id,),
        ).fetchall()
        return {
            "total_items": vault_row["total_items"],
            "total_orig_bytes": vault_row["total_orig_bytes"],
            "total_enc_bytes": vault_row["total_enc_bytes"],
            "total_keys": key_row["total_keys"],
            "by_type": {r["data_type"]: r["count"] for r in type_rows},
        }
    finally:
        conn.close()


# ---- Admin Queries ----

def count_admins() -> int:
    conn = get_conn()
    try:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").fetchone()
        return int(row["cnt"])
    finally:
        conn.close()


def get_admin_overview_stats() -> Dict[str, Any]:
    conn = get_conn()
    try:
        u_row = conn.execute(
            """
            SELECT COUNT(*) AS total_users,
                   COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active_users,
                   COALESCE(SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END), 0) AS total_admins
            FROM users
            """
        ).fetchone()
        v_row = conn.execute(
            """
            SELECT COUNT(*) AS total_items,
                   COALESCE(SUM(original_size), 0) AS total_orig_bytes,
                   COALESCE(SUM(encrypted_size), 0) AS total_enc_bytes
            FROM vault_items
            """
        ).fetchone()
        k_row = conn.execute("SELECT COUNT(*) AS total_keys FROM key_safe").fetchone()
        a_row = conn.execute("SELECT COUNT(*) AS total_logs FROM audit_logs").fetchone()
        type_rows = conn.execute(
            "SELECT data_type, COUNT(*) AS count, COALESCE(SUM(original_size), 0) AS bytes FROM vault_items GROUP BY data_type"
        ).fetchall()
        return {
            "total_users": u_row["total_users"],
            "active_users": u_row["active_users"],
            "total_admins": u_row["total_admins"],
            "total_items": v_row["total_items"],
            "total_orig_bytes": v_row["total_orig_bytes"],
            "total_enc_bytes": v_row["total_enc_bytes"],
            "total_keys": k_row["total_keys"],
            "total_logs": a_row["total_logs"],
            "by_type": {r["data_type"]: {"count": r["count"], "bytes": r["bytes"]} for r in type_rows},
        }
    finally:
        conn.close()


def admin_list_users() -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.role, u.is_active, u.created_at,
                   (SELECT COUNT(*) FROM vault_items v WHERE v.user_id = u.id) AS item_count,
                   (SELECT COALESCE(SUM(v.original_size), 0) FROM vault_items v WHERE v.user_id = u.id) AS total_bytes,
                   (SELECT COUNT(*) FROM key_safe k WHERE k.user_id = u.id) AS key_count,
                   (SELECT MAX(a.created_at) FROM audit_logs a WHERE a.user_id = u.id) AS last_activity
            FROM users u
            ORDER BY u.id ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def admin_update_user(user_id: int, role: Optional[str] = None, is_active: Optional[int] = None) -> bool:
    conn = get_conn()
    try:
        fields = []
        vals: List[Any] = []
        if role is not None:
            fields.append("role = ?")
            vals.append(role)
        if is_active is not None:
            fields.append("is_active = ?")
            vals.append(int(is_active))
        if not fields:
            return False
        vals.append(user_id)
        cur = conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", vals)
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def admin_delete_user(user_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def admin_list_all_vault_items(user_id_filter: Optional[int] = None, data_type_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        where = []
        params: List[Any] = []
        if user_id_filter is not None:
            where.append("v.user_id = ?")
            params.append(user_id_filter)
        if data_type_filter and data_type_filter != "all":
            where.append("v.data_type = ?")
            params.append(data_type_filter)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        rows = conn.execute(
            f"""
            SELECT v.id, v.user_id, u.username AS owner_username, u.email AS owner_email,
                   v.title, v.data_type, v.original_filename, v.mime_type,
                   v.original_size, v.encrypted_size, v.key_safe_id, v.key_fingerprint,
                   v.tags, v.created_at, k.label AS key_label,
                   CASE WHEN k.admin_encrypted_key IS NOT NULL AND k.admin_encrypted_key != '' THEN 1 ELSE 0 END AS has_admin_escrow
            FROM vault_items v
            JOIN users u ON v.user_id = u.id
            LEFT JOIN key_safe k ON v.key_safe_id = k.id
            {clause}
            ORDER BY v.id DESC
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def admin_get_vault_item(item_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT v.*, u.username AS owner_username, k.label AS key_label, k.admin_encrypted_key
            FROM vault_items v
            JOIN users u ON v.user_id = u.id
            LEFT JOIN key_safe k ON v.key_safe_id = k.id
            WHERE v.id = ?
            """,
            (item_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def admin_delete_vault_item(item_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM vault_items WHERE id = ?", (item_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def admin_list_all_keys(user_id_filter: Optional[int] = None) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        where = "WHERE k.user_id = ?" if user_id_filter is not None else ""
        params = (user_id_filter,) if user_id_filter is not None else ()
        rows = conn.execute(
            f"""
            SELECT k.id, k.user_id, u.username AS owner_username, k.label, k.category,
                   k.fingerprint, k.notes, k.created_at, k.updated_at,
                   CASE WHEN k.admin_encrypted_key IS NOT NULL AND k.admin_encrypted_key != '' THEN 1 ELSE 0 END AS has_admin_escrow,
                   (SELECT COUNT(*) FROM vault_items v WHERE v.key_safe_id = k.id) AS linked_items
            FROM key_safe k
            JOIN users u ON k.user_id = u.id
            {where}
            ORDER BY k.id DESC
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def admin_get_key_entry(key_id: int) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute(
            """
            SELECT k.*, u.username AS owner_username
            FROM key_safe k
            JOIN users u ON k.user_id = u.id
            WHERE k.id = ?
            """,
            (key_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def admin_delete_key(key_id: int) -> bool:
    conn = get_conn()
    try:
        cur = conn.execute("DELETE FROM key_safe WHERE id = ?", (key_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def admin_list_all_audit_logs(
    limit: int = 150,
    user_id_filter: Optional[int] = None,
    action_filter: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        where = []
        params: List[Any] = []
        if user_id_filter is not None:
            where.append("a.user_id = ?")
            params.append(user_id_filter)
        if action_filter and action_filter != "all":
            where.append("a.action = ?")
            params.append(action_filter)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        params.append(limit)
        rows = conn.execute(
            f"""
            SELECT a.id, a.user_id, u.username AS owner_username, a.action, a.target, a.details, a.created_at
            FROM audit_logs a
            JOIN users u ON a.user_id = u.id
            {clause}
            ORDER BY a.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
