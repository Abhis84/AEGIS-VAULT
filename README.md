# AEGIS VAULT — AES-256-GCM Encrypted Data Vault & Key Safe

**AEGIS VAULT** is a full-stack, multi-user **AES-256-GCM** encryption platform featuring a **Skeuomorphism + Glassmorphism** web frontend, a Python REST API, SQLite persistence, a dedicated **Key Safe** for managing decryption keys, and a role-based **Admin Command Portal**.

---

## Features

- **User-Based Authentication (Login Required)**
  - Account registration and login protected by `bcrypt` password hashing and `JWT` session tokens.
  - Per-user **Master Vault Key** derived in-memory on login to encrypt and isolate each user's Key Safe.
  - **Dynamic First-Time Admin Setup** via the web UI (or optional environment variables) with zero hardcoded credentials.

- **Universal Data Type Support**
  - Encrypt, store, preview, download (`.enc`), and decrypt:
    - Plain Text & Secure Notes
    - Credentials / API Keys / `.env` files
    - Structured JSON / Configs
    - Documents (`PDF`, `DOCX`, `CSV`, `TXT`, etc.)
    - Images (`PNG`, `JPG`, `WEBP`, `SVG`, etc.) with decrypted in-browser preview
    - Audio & Video (`MP3`, `WAV`, `MP4`, `WEBM`, etc.) with decrypted in-browser playback
    - Archives & arbitrary Binary files (up to 50 MB)

- **Hardware-Grade Key Safe**
  - Stores decryption keys encrypted with the user's Master Vault Key (never stored in plaintext).
  - Built-in key/passphrase generator (`passphrase`, 256-bit `hex`, `base64`, and random `password` modes).
  - SHA-256 key fingerprints, timed key reveal, one-click clipboard copy, and encrypted `.json` keyring backup export.
  - One-click key selection when encrypting or decrypting vault items.

- **Admin Command Portal**
  - Accessible exclusively to users with the `admin` role (`403 Forbidden` for standard users).
  - Global telemetry & storage breakdown by data type.
  - User management: create accounts, promote/demote roles, suspend/activate, and delete users.
  - Global vault & Key Safe inspection with Admin Escrow recovery and global security audit logs.

- **CLI Compatibility**
  - Terminal encryption/decryption via `aes.py` using the `AESGCMv1` binary format (`MAGIC || salt || nonce || tag || ciphertext`).

---

## Project Structure

```text
AES/
├── server.py           # ThreadingHTTPServer REST API & static frontend server
├── crypto_engine.py    # AES-256-GCM (AESGCMv1) & PBKDF2-HMAC-SHA256 engine
├── database.py         # SQLite persistence layer (users, vault_items, key_safe, audit_logs)
├── auth.py             # bcrypt hashing, JWT sessions, Master Vault Key & Admin Escrow
├── aes.py              # CLI tool for terminal file/text encryption & decryption
├── frontend/
│   ├── index.html      # Single-page application shell & Auth Gate
│   ├── styles.css      # Skeuomorphism + Glassmorphism ("Skeuo-Glass") design system
│   └── app.js          # Client-side logic for Vault, Key Safe, Workbench & Admin Portal
├── .gitignore          # Excludes runtime DB, secrets, and build artifacts
└── README.md
```

---

## Getting Started

### Prerequisites
- Python 3.10+ with `cryptography`, `bcrypt`, and `PyJWT` (`jwt`) installed.

### Run the Web Application
```bash
python3 server.py
```
By default, the server starts at `http://127.0.0.1:8000` (override with `PORT=8080 python3 server.py`).

### First-Time Admin Setup
1. Open `http://127.0.0.1:8000` in your browser.
2. On a fresh database, the **First-Time Setup** screen prompts you to create the initial Administrator username, email, and master password.
3. Once created, the setup endpoint locks automatically and standard **Unlock Vault / Create Account** login tabs are shown.

*(Optional)* You can also pre-seed the initial admin via environment variables before starting `server.py`:
```bash
AEGIS_ADMIN_USER=admin AEGIS_ADMIN_EMAIL=admin@example.com AEGIS_ADMIN_PASSWORD=your_strong_password python3 server.py
```

---

## CLI Usage (`aes.py`)

```bash
# Encrypt a file
./aes.py encrypt-file -i secret.txt -o secret.txt.enc

# Decrypt a file
./aes.py decrypt-file -i secret.txt.enc -o secret.txt.dec

# Encrypt text (outputs Base64 AESGCMv1 blob)
./aes.py encrypt-text -t "hello world"

# Decrypt Base64 text
./aes.py decrypt-text -t <BASE64STRING>
```

---

## Security & Git Hygiene
Runtime files—including `data/aes_vault.db`, `.jwt_secret`, `.admin_escrow_key`, and `.env`—are excluded by `.gitignore` so no credentials, keys, or user data are committed to version control.
