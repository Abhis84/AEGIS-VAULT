#!/usr/bin/env python3
"""
server.py
HTTP server & REST API for the AES-256-GCM Encrypted Data Vault & Key Safe.
Serves the Skeuomorphism + Glassmorphism web frontend and all authenticated crypto/vault APIs.
"""

import base64
import json
import mimetypes
import os
import re
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from auth import (
    admin_create_user,
    authenticate_token,
    ensure_admin_from_env,
    get_admin_escrow_key,
    login_user,
    logout_token,
    register_user,
    setup_initial_admin,
)
from crypto_engine import (
    decrypt_bytes,
    decrypt_with_raw_key,
    encrypt_bytes,
    encrypt_with_raw_key,
    generate_strong_key,
    key_fingerprint,
)
from database import (
    add_audit_log,
    admin_delete_key,
    admin_delete_user,
    admin_delete_vault_item,
    admin_get_key_entry,
    admin_get_vault_item,
    admin_list_all_audit_logs,
    admin_list_all_keys,
    admin_list_all_vault_items,
    admin_list_users,
    admin_update_user,
    create_key_entry,
    create_vault_item,
    delete_key_entry,
    delete_vault_item,
    get_admin_overview_stats,
    get_key_entry,
    get_user_stats,
    get_vault_item,
    init_db,
    list_audit_logs,
    list_key_entries,
    list_vault_items,
    count_admins,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
MAX_BODY_BYTES = 50 * 1024 * 1024  # 50 MB limit


class AESVaultHandler(BaseHTTPRequestHandler):
    server_version = "AESVault/2.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise server log
        sys.stdout.write(f"[{self.log_date_time_string()}] {format % args}\n")
        sys.stdout.flush()

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, data: bytes, content_type: str, filename: Optional[str] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            safe_name = re.sub(r'[^A-Za-z0-9._-]', "_", filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError("Payload exceeds 50 MB limit.")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid JSON request body.") from exc

    def _get_bearer_token(self) -> str:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        return ""

    def _require_auth(self) -> Optional[Tuple[Dict[str, Any], bytes]]:
        token = self._get_bearer_token()
        res = authenticate_token(token)
        if not res:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required. Please log in."})
            return None
        return res

    def _require_admin(self) -> Optional[Tuple[Dict[str, Any], bytes]]:
        auth = self._require_auth()
        if not auth:
            return None
        user, _ = auth
        if user.get("role") != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator privileges required."})
            return None
        return auth

    def _resolve_password(self, user_id: int, master_key: bytes, body: Dict[str, Any]) -> Tuple[str, Optional[int]]:
        """
        Resolve encryption/decryption password from either `key_safe_id` or `password`.
        Returns (password_str, key_safe_id_or_None).
        """
        key_safe_id = body.get("key_safe_id")
        if key_safe_id is not None and str(key_safe_id).strip() != "":
            kid = int(key_safe_id)
            entry = get_key_entry(user_id, kid)
            if not entry:
                raise ValueError("Selected Key Safe entry was not found.")
            secret_bytes = decrypt_with_raw_key(entry["encrypted_key"], master_key)
            return secret_bytes.decode("utf-8"), kid

        password = body.get("password", "")
        if not password:
            raise ValueError("Please provide an encryption key/password or select one from your Key Safe.")
        return str(password), None

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        else:
            rel_path = rel_path.lstrip("/")

        safe_path = os.path.normpath(os.path.join(FRONTEND_DIR, rel_path))
        if not safe_path.startswith(FRONTEND_DIR) or not os.path.isfile(safe_path):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        mime, _ = mimetypes.guess_type(safe_path)
        if not mime:
            mime = "application/octet-stream"
        with open(safe_path, "rb") as f:
            data = f.read()
        self._send_bytes(HTTPStatus.OK, data, mime)

    # ---- HTTP Methods ----

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        if path == "/api/auth/setup-status":
            self._send_json(HTTPStatus.OK, {"needs_admin_setup": count_admins() == 0})
            return

        auth = self._require_auth()
        if not auth:
            return
        user, master_key = auth
        user_id = user["id"]

        try:
            if path == "/api/auth/me":
                stats = get_user_stats(user_id)
                self._send_json(HTTPStatus.OK, {"user": user, "stats": stats})
                return

            if path == "/api/stats":
                stats = get_user_stats(user_id)
                logs = list_audit_logs(user_id, limit=12)
                self._send_json(HTTPStatus.OK, {"stats": stats, "recent_logs": logs})
                return

            if path == "/api/keys":
                keys = list_key_entries(user_id)
                self._send_json(HTTPStatus.OK, {"keys": keys})
                return

            if path == "/api/keys/export":
                keys = list_key_entries(user_id)
                # Export full encrypted entries (still encrypted with user's Master Vault Key)
                full_entries = []
                for k in keys:
                    full = get_key_entry(user_id, k["id"])
                    if full:
                        full_entries.append({
                            "label": full["label"],
                            "category": full["category"],
                            "fingerprint": full["fingerprint"],
                            "encrypted_key": full["encrypted_key"],
                            "notes": full["notes"],
                            "created_at": full["created_at"],
                        })
                export_payload = json.dumps(
                    {"format": "AESVault-Keyring-v1", "owner": user["username"], "keys": full_entries},
                    indent=2,
                ).encode("utf-8")
                add_audit_log(user_id, "KEYRING_EXPORT", "Key Safe", f"Exported {len(full_entries)} encrypted keys")
                self._send_bytes(
                    HTTPStatus.OK,
                    export_payload,
                    "application/json",
                    filename=f"{user['username']}_keyring_backup.json",
                )
                return

            if path == "/api/vault":
                qs = parse_qs(parsed.query)
                dtype = qs.get("type", ["all"])[0]
                items = list_vault_items(user_id, dtype)
                self._send_json(HTTPStatus.OK, {"items": items})
                return

            m_dl = re.fullmatch(r"/api/vault/(\d+)/download", path)
            if m_dl:
                item_id = int(m_dl.group(1))
                item = get_vault_item(user_id, item_id)
                if not item:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
                    return
                fname = (item["original_filename"] or item["title"] or f"vault_{item_id}") + ".enc"
                add_audit_log(user_id, "VAULT_DOWNLOAD_ENC", item["title"], f"Downloaded .enc ({item['encrypted_size']} bytes)")
                self._send_bytes(HTTPStatus.OK, item["encrypted_blob"], "application/octet-stream", filename=fname)
                return

            if path == "/api/audit":
                logs = list_audit_logs(user_id, limit=60)
                self._send_json(HTTPStatus.OK, {"logs": logs})
                return

            # ---- Admin GET Routes ----
            if path.startswith("/api/admin/"):
                if user.get("role") != "admin":
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator privileges required."})
                    return

                qs = parse_qs(parsed.query)
                uid_filter = int(qs["user_id"][0]) if qs.get("user_id", [""])[0].isdigit() else None

                if path == "/api/admin/overview":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "stats": get_admin_overview_stats(),
                            "users": admin_list_users(),
                        },
                    )
                    return

                if path == "/api/admin/users":
                    self._send_json(HTTPStatus.OK, {"users": admin_list_users()})
                    return

                if path == "/api/admin/vault":
                    dtype = qs.get("type", ["all"])[0]
                    self._send_json(
                        HTTPStatus.OK,
                        {"items": admin_list_all_vault_items(uid_filter, dtype)},
                    )
                    return

                m_adl = re.fullmatch(r"/api/admin/vault/(\d+)/download", path)
                if m_adl:
                    item_id = int(m_adl.group(1))
                    item = admin_get_vault_item(item_id)
                    if not item:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
                        return
                    fname = (item["original_filename"] or item["title"] or f"vault_{item_id}") + ".enc"
                    add_audit_log(user_id, "ADMIN_DOWNLOAD_ENC", item["title"], f"Owner={item['owner_username']}")
                    self._send_bytes(HTTPStatus.OK, item["encrypted_blob"], "application/octet-stream", filename=fname)
                    return

                if path == "/api/admin/keys":
                    self._send_json(HTTPStatus.OK, {"keys": admin_list_all_keys(uid_filter)})
                    return

                if path == "/api/admin/audit":
                    action_filter = qs.get("action", ["all"])[0]
                    limit = int(qs.get("limit", ["150"])[0])
                    self._send_json(
                        HTTPStatus.OK,
                        {"logs": admin_list_all_audit_logs(limit=limit, user_id_filter=uid_filter, action_filter=action_filter)},
                    )
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        # Public auth routes
        if path == "/api/auth/setup-admin":
            try:
                user_id, token, user_info = setup_initial_admin(
                    body.get("username", ""),
                    body.get("email", ""),
                    body.get("password", ""),
                )
                add_audit_log(user_id, "ADMIN_BOOTSTRAP", user_info["username"], "Initial administrator account created")
                self._send_json(HTTPStatus.CREATED, {"token": token, "user": user_info})
            except PermissionError as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/auth/register":
            try:
                user_id, token, user_info = register_user(
                    body.get("username", ""),
                    body.get("email", ""),
                    body.get("password", ""),
                )
                add_audit_log(user_id, "REGISTER", user_info["username"], "Account & Master Vault Key initialized")
                self._send_json(HTTPStatus.CREATED, {"token": token, "user": user_info})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/auth/login":
            try:
                token, user_info = login_user(body.get("identifier", ""), body.get("password", ""))
                add_audit_log(user_info["id"], "LOGIN", user_info["username"], "Vault unlocked")
                self._send_json(HTTPStatus.OK, {"token": token, "user": user_info})
            except ValueError as exc:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
            return

        # Protected routes
        auth = self._require_auth()
        if not auth:
            return
        user, master_key = auth
        user_id = user["id"]

        try:
            if path == "/api/auth/logout":
                logout_token(self._get_bearer_token())
                add_audit_log(user_id, "LOGOUT", user["username"], "Session locked")
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path == "/api/keys/generate":
                mode = body.get("mode", "passphrase")
                length = int(body.get("length", 24))
                gen = generate_strong_key(mode=mode, length=length)
                self._send_json(
                    HTTPStatus.OK,
                    {"generated_key": gen, "fingerprint": key_fingerprint(gen)},
                )
                return

            if path == "/api/keys":
                label = str(body.get("label", "")).strip()
                category = str(body.get("category", "general")).strip() or "general"
                secret_key = str(body.get("secret_key", ""))
                notes = str(body.get("notes", "")).strip()
                if not label:
                    raise ValueError("Key label is required.")
                if not secret_key:
                    raise ValueError("Secret key / passphrase cannot be empty.")

                enc_key = encrypt_with_raw_key(secret_key.encode("utf-8"), master_key)
                admin_enc_key = encrypt_with_raw_key(secret_key.encode("utf-8"), get_admin_escrow_key())
                fp = key_fingerprint(secret_key)
                kid = create_key_entry(user_id, label, category, enc_key, fp, notes, admin_encrypted_key=admin_enc_key)
                add_audit_log(user_id, "KEY_SAVED", label, f"Fingerprint {fp}")
                self._send_json(HTTPStatus.CREATED, {"id": kid, "fingerprint": fp})
                return

            m_rev = re.fullmatch(r"/api/keys/(\d+)/reveal", path)
            if m_rev:
                kid = int(m_rev.group(1))
                entry = get_key_entry(user_id, kid)
                if not entry:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Key entry not found."})
                    return
                plain = decrypt_with_raw_key(entry["encrypted_key"], master_key).decode("utf-8")
                add_audit_log(user_id, "KEY_REVEALED", entry["label"], f"Fingerprint {entry['fingerprint']}")
                self._send_json(HTTPStatus.OK, {"id": kid, "label": entry["label"], "secret_key": plain, "fingerprint": entry["fingerprint"]})
                return

            if path == "/api/encrypt":
                data_type = str(body.get("data_type", "text")).strip() or "text"
                title = str(body.get("title", "")).strip() or f"Untitled {data_type}"
                original_filename = str(body.get("original_filename", "")).strip()
                mime_type = str(body.get("mime_type", "")).strip() or "application/octet-stream"
                tags = str(body.get("tags", "")).strip()
                save_to_vault = bool(body.get("save_to_vault", True))
                save_key_to_safe = bool(body.get("save_key_to_safe", False))
                key_label = str(body.get("key_label", "")).strip()

                if "content_b64" in body and body["content_b64"] is not None:
                    plaintext_bytes = base64.b64decode(body["content_b64"])
                elif "plaintext" in body and body["plaintext"] is not None:
                    plaintext_bytes = str(body["plaintext"]).encode("utf-8")
                    if mime_type == "application/octet-stream":
                        mime_type = "text/plain; charset=utf-8"
                else:
                    raise ValueError("No data provided to encrypt.")

                password, used_key_id = self._resolve_password(user_id, master_key, body)
                fp = key_fingerprint(password)

                if save_key_to_safe and used_key_id is None:
                    label_to_use = key_label or f"Key for {title}"
                    enc_key = encrypt_with_raw_key(password.encode("utf-8"), master_key)
                    admin_enc_key = encrypt_with_raw_key(password.encode("utf-8"), get_admin_escrow_key())
                    used_key_id = create_key_entry(
                        user_id, label_to_use, data_type, enc_key, fp, f"Auto-saved with {title}", admin_encrypted_key=admin_enc_key
                    )
                    add_audit_log(user_id, "KEY_SAVED", label_to_use, f"Auto-saved (FP {fp})")

                encrypted_blob = encrypt_bytes(plaintext_bytes, password)
                vault_item_id = None
                if save_to_vault:
                    vault_item_id = create_vault_item(
                        user_id=user_id,
                        title=title,
                        data_type=data_type,
                        original_filename=original_filename,
                        mime_type=mime_type,
                        original_size=len(plaintext_bytes),
                        encrypted_blob=encrypted_blob,
                        key_safe_id=used_key_id,
                        key_fingerprint=fp,
                        tags=tags,
                    )
                    add_audit_log(user_id, "ENCRYPT_SAVE", title, f"Type={data_type}, {len(plaintext_bytes)}B -> {len(encrypted_blob)}B")
                else:
                    add_audit_log(user_id, "ENCRYPT_WORKBENCH", title, f"Type={data_type}, {len(plaintext_bytes)}B")

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "vault_item_id": vault_item_id,
                        "key_safe_id": used_key_id,
                        "key_fingerprint": fp,
                        "original_size": len(plaintext_bytes),
                        "encrypted_size": len(encrypted_blob),
                        "encrypted_b64": base64.b64encode(encrypted_blob).decode("ascii"),
                    },
                )
                return

            if path == "/api/decrypt":
                password, _ = self._resolve_password(user_id, master_key, body)
                vault_item_id = body.get("vault_item_id")

                title = "Workbench Payload"
                data_type = "binary"
                original_filename = "decrypted_file"
                mime_type = "application/octet-stream"

                if vault_item_id is not None:
                    item = get_vault_item(user_id, int(vault_item_id))
                    if not item:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
                        return
                    blob = item["encrypted_blob"]
                    title = item["title"]
                    data_type = item["data_type"]
                    original_filename = item["original_filename"] or item["title"]
                    mime_type = item["mime_type"] or "application/octet-stream"
                elif body.get("encrypted_b64"):
                    blob = base64.b64decode(body["encrypted_b64"])
                else:
                    raise ValueError("Provide either a vault_item_id or encrypted_b64 payload.")

                plaintext_bytes = decrypt_bytes(blob, password)
                add_audit_log(user_id, "DECRYPT", title, f"Decrypted {len(plaintext_bytes)} bytes")

                text_preview = None
                if mime_type.startswith("text/") or data_type in ("text", "note", "credentials", "json"):
                    try:
                        text_preview = plaintext_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        text_preview = None

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "title": title,
                        "data_type": data_type,
                        "original_filename": original_filename,
                        "mime_type": mime_type,
                        "size": len(plaintext_bytes),
                        "plaintext_b64": base64.b64encode(plaintext_bytes).decode("ascii"),
                        "text_preview": text_preview,
                    },
                )
                return

            # ---- Admin POST Routes ----
            if path.startswith("/api/admin/"):
                if user.get("role") != "admin":
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator privileges required."})
                    return

                if path == "/api/admin/users":
                    new_uid = admin_create_user(
                        body.get("username", ""),
                        body.get("email", ""),
                        body.get("password", ""),
                        body.get("role", "user"),
                    )
                    add_audit_log(user_id, "ADMIN_CREATE_USER", body.get("username", ""), f"Role={body.get('role', 'user')}")
                    self._send_json(HTTPStatus.CREATED, {"id": new_uid})
                    return

                m_akrev = re.fullmatch(r"/api/admin/keys/(\d+)/reveal", path)
                if m_akrev:
                    kid = int(m_akrev.group(1))
                    entry = admin_get_key_entry(kid)
                    if not entry:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Key entry not found."})
                        return
                    if not entry.get("admin_encrypted_key"):
                        raise ValueError("This key was created without Admin Escrow.")
                    plain = decrypt_with_raw_key(entry["admin_encrypted_key"], get_admin_escrow_key()).decode("utf-8")
                    add_audit_log(user_id, "ADMIN_KEY_REVEAL", f"{entry['owner_username']}:{entry['label']}", f"FP {entry['fingerprint']}")
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "id": kid,
                            "label": entry["label"],
                            "owner_username": entry["owner_username"],
                            "secret_key": plain,
                            "fingerprint": entry["fingerprint"],
                        },
                    )
                    return

                m_avdec = re.fullmatch(r"/api/admin/vault/(\d+)/decrypt", path)
                if m_avdec:
                    item_id = int(m_avdec.group(1))
                    item = admin_get_vault_item(item_id)
                    if not item:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
                        return
                    password = str(body.get("password", ""))
                    if body.get("use_escrow") and item.get("admin_encrypted_key"):
                        password = decrypt_with_raw_key(item["admin_encrypted_key"], get_admin_escrow_key()).decode("utf-8")
                    if not password:
                        raise ValueError("Provide a decryption password or use an item with Admin Escrow.")

                    plaintext_bytes = decrypt_bytes(item["encrypted_blob"], password)
                    add_audit_log(user_id, "ADMIN_DECRYPT", f"{item['owner_username']}:{item['title']}", f"{len(plaintext_bytes)} bytes")

                    text_preview = None
                    mime_type = item["mime_type"] or "application/octet-stream"
                    if mime_type.startswith("text/") or item["data_type"] in ("text", "note", "credentials", "json"):
                        try:
                            text_preview = plaintext_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            text_preview = None

                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "title": item["title"],
                            "owner_username": item["owner_username"],
                            "data_type": item["data_type"],
                            "original_filename": item["original_filename"] or item["title"],
                            "mime_type": mime_type,
                            "size": len(plaintext_bytes),
                            "plaintext_b64": base64.b64encode(plaintext_bytes).decode("ascii"),
                            "text_preview": text_preview,
                        },
                    )
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Server error: {exc}"})

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        auth = self._require_admin()
        if not auth:
            return
        user, _ = auth
        user_id = user["id"]

        try:
            body = self._read_json_body()
            m_usr = re.fullmatch(r"/api/admin/users/(\d+)", path)
            if m_usr:
                target_uid = int(m_usr.group(1))
                role = body.get("role")
                is_active = body.get("is_active")
                if target_uid == user_id and (role == "user" or is_active == 0):
                    raise ValueError("You cannot demote or suspend your own active admin account.")
                if role is not None and role not in ("user", "admin"):
                    raise ValueError("Role must be 'user' or 'admin'.")
                if admin_update_user(target_uid, role=role, is_active=is_active):
                    add_audit_log(user_id, "ADMIN_UPDATE_USER", f"User #{target_uid}", f"role={role}, is_active={is_active}")
                    self._send_json(HTTPStatus.OK, {"ok": True})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        auth = self._require_auth()
        if not auth:
            return
        user, _ = auth
        user_id = user["id"]

        if path.startswith("/api/admin/"):
            if user.get("role") != "admin":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator privileges required."})
                return

            m_au = re.fullmatch(r"/api/admin/users/(\d+)", path)
            if m_au:
                target_uid = int(m_au.group(1))
                if target_uid == user_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Cannot delete your own active admin account."})
                    return
                if admin_delete_user(target_uid):
                    add_audit_log(user_id, "ADMIN_DELETE_USER", f"User #{target_uid}", "User and all vault data deleted")
                    self._send_json(HTTPStatus.OK, {"ok": True})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
                return

            m_av = re.fullmatch(r"/api/admin/vault/(\d+)", path)
            if m_av:
                vid = int(m_av.group(1))
                if admin_delete_vault_item(vid):
                    add_audit_log(user_id, "ADMIN_DELETE_VAULT", f"Item #{vid}", "Deleted by admin")
                    self._send_json(HTTPStatus.OK, {"ok": True})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
                return

            m_ak = re.fullmatch(r"/api/admin/keys/(\d+)", path)
            if m_ak:
                kid = int(m_ak.group(1))
                if admin_delete_key(kid):
                    add_audit_log(user_id, "ADMIN_DELETE_KEY", f"Key #{kid}", "Deleted by admin")
                    self._send_json(HTTPStatus.OK, {"ok": True})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Key entry not found."})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
            return

        m_key = re.fullmatch(r"/api/keys/(\d+)", path)
        if m_key:
            kid = int(m_key.group(1))
            if delete_key_entry(user_id, kid):
                add_audit_log(user_id, "KEY_DELETED", f"Key #{kid}", "Removed from Key Safe")
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Key entry not found."})
            return

        m_vault = re.fullmatch(r"/api/vault/(\d+)", path)
        if m_vault:
            vid = int(m_vault.group(1))
            if delete_vault_item(user_id, vid):
                add_audit_log(user_id, "VAULT_DELETED", f"Item #{vid}", "Removed from Data Vault")
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Vault item not found."})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    init_db()
    env_admin = ensure_admin_from_env()
    server = ThreadingHTTPServer((host, port), AESVaultHandler)
    print(f"AES-256-GCM Vault & Key Safe running at http://{host}:{port}")
    if env_admin:
        print(f"Admin account initialized from environment for '{env_admin}'")
    elif count_admins() == 0:
        print("No admin account yet — open the web UI to complete first-time Admin Setup.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    run_server(port=port)
