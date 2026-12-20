"""
crypto_engine.py
Core AES-256-GCM cryptographic engine for the AES Vault & Key Safe platform.
Compatible with the AESGCMv1 binary format used by aes.py.
"""

import base64
import hashlib
import os
import secrets
import string
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"AESGCMv1"  # 8 bytes
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_LEN = 32  # 256-bit
PBKDF2_ITERS = 200_000

WORD_LIST = [
    "amber", "anchor", "atlas", "aurora", "beacon", "bison", "blade", "blizzard",
    "boulder", "breeze", "bronze", "canyon", "carbon", "cascade", "cedar", "cipher",
    "citadel", "cobalt", "comet", "compass", "copper", "coral", "cosmos", "crater",
    "crimson", "crystal", "cypress", "dagger", "delta", "diamond", "dynamo", "eclipse",
    "emerald", "ember", "enigma", "falcon", "flint", "forge", "fortress", "frost",
    "galaxy", "garnet", "geyser", "glacier", "granite", "griffin", "harbor", "horizon",
    "ignite", "indigo", "iron", "ivory", "jade", "jasper", "jolt", "kestrel",
    "kinetic", "krypton", "labyrinth", "lantern", "laser", "lattice", "lava", "legend",
    "lumen", "lunar", "magnet", "marble", "matrix", "mercury", "meteor", "mirage",
    "monolith", "nebula", "nectar", "neutron", "nexus", "nimbus", "obsidian", "omega",
    "onyx", "opal", "orbit", "orchid", "orion", "osprey", "oxide", "paladin",
    "panther", "paradox", "pearl", "pendulum", "phantom", "phoenix", "pinnacle", "plasma",
    "platinum", "prism", "pulsar", "pyramid", "quantum", "quartz", "quasar", "quiver",
    "radium", "raptor", "raven", "reactor", "relic", "ridge", "ripple", "rocket",
    "ruby", "saber", "saffron", "sapphire", "saturn", "scarlet", "scepter", "sentinel",
    "shadow", "shield", "sierra", "signal", "silver", "solstice", "sonar", "spark",
    "spectra", "sphere", "sphinx", "spiral", "spire", "spruce", "starlight", "steel",
    "stellar", "storm", "stratum", "summit", "sunburst", "surge", "talon", "tempest",
    "terra", "thistle", "thunder", "timber", "titan", "topaz", "torch", "torrent",
    "trident", "trinity", "tundra", "turbine", "twilight", "typhoon", "umbra", "valkyrie",
    "valley", "vanguard", "vector", "velvet", "vertex", "vortex", "warden", "whisper",
    "wildfire", "willow", "winter", "xenon", "zenith", "zephyr", "zircon", "zodiac"
]


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERS) -> bytes:
    """Derive a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """
    Encrypt plaintext bytes with a password using AES-256-GCM.
    Output format: MAGIC(8) || salt(16) || nonce(12) || tag(16) || ciphertext
    """
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    ciphertext = ct_with_tag[:-TAG_SIZE]
    tag = ct_with_tag[-TAG_SIZE:]
    return MAGIC + salt + nonce + tag + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    """
    Decrypt an AESGCMv1 blob using the given password.
    Raises ValueError if the format is invalid or authentication fails.
    """
    min_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE + TAG_SIZE
    if len(blob) < min_len:
        raise ValueError("Input too short or corrupt.")
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid file format (AESGCMv1 header missing).")

    offset = len(MAGIC)
    salt = blob[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = blob[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    tag = blob[offset : offset + TAG_SIZE]
    offset += TAG_SIZE
    ciphertext = blob[offset:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext + tag, None)
    except Exception as exc:
        raise ValueError("Decryption failed: incorrect key/password or corrupted data.") from exc


def encrypt_with_raw_key(plaintext: bytes, raw_key: bytes) -> str:
    """
    Encrypt bytes directly with a 32-byte raw AES-256 key (e.g., User Master Vault Key).
    Returns a base64-encoded string: nonce(12) || ciphertext_with_tag.
    """
    if len(raw_key) != KEY_LEN:
        raise ValueError("Raw key must be 32 bytes.")
    nonce = os.urandom(NONCE_SIZE)
    ct_with_tag = AESGCM(raw_key).encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ct_with_tag).decode("ascii")


def decrypt_with_raw_key(b64_blob: str, raw_key: bytes) -> bytes:
    """
    Decrypt a base64-encoded blob produced by encrypt_with_raw_key.
    """
    if len(raw_key) != KEY_LEN:
        raise ValueError("Raw key must be 32 bytes.")
    raw = base64.b64decode(b64_blob)
    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Corrupt encrypted key entry.")
    nonce = raw[:NONCE_SIZE]
    ct_with_tag = raw[NONCE_SIZE:]
    try:
        return AESGCM(raw_key).decrypt(nonce, ct_with_tag, None)
    except Exception as exc:
        raise ValueError("Failed to unlock key entry with current master key.") from exc


def key_fingerprint(secret: str) -> str:
    """Return a short non-reversible SHA-256 fingerprint for UI verification."""
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest().upper()
    return f"{digest[0:4]}:{digest[4:8]}:{digest[8:12]}:{digest[12:16]}"


def generate_strong_key(mode: str = "passphrase", length: int = 24) -> str:
    """Generate a cryptographically secure key or passphrase."""
    if mode == "hex":
        return secrets.token_hex(32)  # 256-bit hex
    if mode == "base64":
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
    if mode == "password":
        length = max(12, min(length, 64))
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]"
        return "".join(secrets.choice(alphabet) for _ in range(length))
    # Default: 5-word diceware-style passphrase + 2-digit number
    words = [secrets.choice(WORD_LIST).capitalize() for _ in range(5)]
    num = secrets.randbelow(90) + 10
    return "-".join(words) + f"-{num}"
