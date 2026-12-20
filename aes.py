#!/usr/bin/env python3
"""
aes.py
Terminal AES-256-GCM file/text encryptor (CLI).
Uses crypto_engine (AESGCMv1 format with PBKDF2-HMAC-SHA256).

Usage examples:
  Encrypt a file:
    ./aes.py encrypt-file -i secret.txt -o secret.txt.enc
  Decrypt a file:
    ./aes.py decrypt-file -i secret.txt.enc -o secret.txt.dec
  Encrypt a short text (prints base64):
    ./aes.py encrypt-text -t "hello world"
  Decrypt a short text (base64 input):
    ./aes.py decrypt-text -t BASE64STRING
"""

import argparse
import base64
import getpass
from crypto_engine import decrypt_bytes, encrypt_bytes


def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as f:
        data = f.read()
    blob = encrypt_bytes(data, password)
    with open(out_path, "wb") as f:
        f.write(blob)
    print(f"Encrypted {in_path} -> {out_path} ({len(blob)} bytes)")


def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    with open(in_path, "rb") as f:
        blob = f.read()
    plaintext = decrypt_bytes(blob, password)
    with open(out_path, "wb") as f:
        f.write(plaintext)
    print(f"Decrypted {in_path} -> {out_path} ({len(plaintext)} bytes)")


def encrypt_text_print_b64(text: str, password: str) -> None:
    blob = encrypt_bytes(text.encode("utf-8"), password)
    print(base64.b64encode(blob).decode("ascii"))


def decrypt_text_from_b64(b64: str, password: str) -> None:
    blob = base64.b64decode(b64)
    plaintext = decrypt_bytes(blob, password)
    print(plaintext.decode("utf-8", errors="replace"))


def secure_get_password(prompt: str = "Password: ") -> str:
    pw = getpass.getpass(prompt)
    if pw == "":
        print("Warning: empty password. This is insecure.")
    return pw


def main() -> None:
    p = argparse.ArgumentParser(description="AES-256-GCM file/text encryptor (terminal).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("encrypt-file", help="Encrypt a file")
    s.add_argument("-i", "--input", required=True)
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--password", help="(optional) password on command line (not recommended)")

    s2 = sub.add_parser("decrypt-file", help="Decrypt a file")
    s2.add_argument("-i", "--input", required=True)
    s2.add_argument("-o", "--output", required=True)
    s2.add_argument("--password", help="(optional) password on command line (not recommended)")

    s3 = sub.add_parser("encrypt-text", help="Encrypt text and print base64 blob")
    s3.add_argument("-t", "--text", required=True)
    s3.add_argument("--password", help="(optional) password on command line (not recommended)")

    s4 = sub.add_parser("decrypt-text", help="Decrypt base64 blob and print text")
    s4.add_argument("-t", "--text", required=True, help="base64 blob produced by encrypt-text")
    s4.add_argument("--password", help="(optional) password on command line (not recommended)")

    args = p.parse_args()
    password = getattr(args, "password", None) or secure_get_password()

    try:
        if args.cmd == "encrypt-file":
            encrypt_file(args.input, args.output, password)
        elif args.cmd == "decrypt-file":
            decrypt_file(args.input, args.output, password)
        elif args.cmd == "encrypt-text":
            encrypt_text_print_b64(args.text, password)
        elif args.cmd == "decrypt-text":
            decrypt_text_from_b64(args.text, password)
    except (ValueError, OSError) as e:
        print("Error:", str(e))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
