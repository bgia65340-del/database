"""Cryptographic primitives for DATARIN:
- AES-256-GCM authenticated encryption with unique 96-bit nonces and key rotation
- Envelope encryption helpers (per-backup random DEK wrapped with master key)
- Argon2id password hashing with random salt
- HMAC-SHA256 API token hashing and constant-time comparisons
- 256-bit CSPRNG token/code generators
- Pure-Python RFC 6238 TOTP (2FA)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Dict, List, Optional, Tuple

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Argon2id tuned for security while keeping RAM modest on Render Free (32 MB memory cost)
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=32768,  # 32 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def _derive_32byte_key(raw_secret: str) -> bytes:
    """Derive a deterministic 256-bit key from an environment secret string.

    Accepts raw base64/hex 32-byte keys directly when exact length, or stretches
    via SHA-256 with domain separation so valid AES-256 keys are always produced.
    """
    if not raw_secret:
        raise ValueError("Encryption master key is not configured.")
    stripped = raw_secret.strip()
    # Try urlsafe/standard base64 32 bytes
    try:
        decoded = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    # Try hex 64 chars (32 bytes)
    if len(stripped) == 64:
        try:
            return bytes.fromhex(stripped)
        except ValueError:
            pass
    return hashlib.sha256(b"datarin-aes256gcm-v1:" + stripped.encode("utf-8")).digest()


class KeyRingCipher:
    """AES-256-GCM cipher supporting key rotation without re-encrypting downtime.

    Ciphertext wire format:
        v1:<key_id>:<base64url(nonce_12B)>:<base64url(ciphertext+tag)>
    """

    def __init__(
        self,
        primary_key_secret: str,
        primary_key_id: str = "k1",
        previous_keys_spec: str = "",
    ) -> None:
        self.primary_key_id = primary_key_id or "k1"
        self._keys: Dict[str, bytes] = {}
        if primary_key_secret:
            self._keys[self.primary_key_id] = _derive_32byte_key(primary_key_secret)
        # Parse optional previous keys formatted as "k0:secret0,k_old:secret1" or single secret
        if previous_keys_spec:
            for idx, entry in enumerate(previous_keys_spec.split(",")):
                entry = entry.strip()
                if not entry:
                    continue
                if ":" in entry:
                    kid, secret = entry.split(":", 1)
                    self._keys[kid.strip()] = _derive_32byte_key(secret.strip())
                else:
                    self._keys[f"prev{idx}"] = _derive_32byte_key(entry)

    def encrypt_str(self, plaintext: str, aad: str = "") -> str:
        return self.encrypt_bytes(plaintext.encode("utf-8"), aad=aad)

    def decrypt_str(self, token: str, aad: str = "") -> str:
        return self.decrypt_bytes(token, aad=aad).decode("utf-8")

    def encrypt_bytes(self, plaintext: bytes, aad: str = "") -> str:
        if self.primary_key_id not in self._keys:
            raise ValueError("Master encryption key is unavailable.")
        key = self._keys[self.primary_key_id]
        nonce = os.urandom(12)  # Fresh 96-bit CSPRNG nonce per encryption
        aad_bytes = aad.encode("utf-8") if aad else None
        ct = AESGCM(key).encrypt(nonce, plaintext, aad_bytes)
        nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
        ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
        return f"v1:{self.primary_key_id}:{nonce_b64}:{ct_b64}"

    def decrypt_bytes(self, token: str, aad: str = "") -> bytes:
        parts = token.split(":")
        if len(parts) != 4 or parts[0] != "v1":
            raise ValueError("Invalid encrypted payload format.")
        _, key_id, nonce_b64, ct_b64 = parts
        key = self._keys.get(key_id)
        if key is None:
            # Fallback attempt across keyring in case key_id label changed during migration
            aad_bytes = aad.encode("utf-8") if aad else None
            nonce = base64.urlsafe_b64decode(nonce_b64)
            ct = base64.urlsafe_b64decode(ct_b64)
            for candidate in self._keys.values():
                try:
                    return AESGCM(candidate).decrypt(nonce, ct, aad_bytes)
                except Exception:
                    continue
            raise ValueError(f"Decryption key '{key_id}' not found.")
        nonce = base64.urlsafe_b64decode(nonce_b64)
        ct = base64.urlsafe_b64decode(ct_b64)
        aad_bytes = aad.encode("utf-8") if aad else None
        return AESGCM(key).decrypt(nonce, ct, aad_bytes)

    def rotate_ciphertext(self, token: str, aad: str = "") -> Tuple[str, bool]:
        """Re-encrypt ciphertext under the current primary key if encrypted by an older key."""
        parts = token.split(":")
        if len(parts) == 4 and parts[1] == self.primary_key_id:
            return token, False
        raw = self.decrypt_bytes(token, aad=aad)
        return self.encrypt_bytes(raw, aad=aad), True

    # ---- Backup Envelope Encryption (Streaming Chunked AES-256-GCM) ----
    @staticmethod
    def generate_dek() -> bytes:
        return os.urandom(32)

    def wrap_dek(self, dek: bytes, aad: str) -> str:
        return self.encrypt_bytes(dek, aad=aad)

    def unwrap_dek(self, wrapped: str, aad: str) -> bytes:
        return self.decrypt_bytes(wrapped, aad=aad)


def hash_password(password: str) -> str:
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> Tuple[bool, bool]:
    """Verify Argon2id password hash. Returns (is_valid, needs_rehash)."""
    try:
        valid = _PASSWORD_HASHER.verify(password_hash, password)
        needs_rehash = _PASSWORD_HASHER.check_needs_rehash(password_hash) if valid else False
        return valid, needs_rehash
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False


def hmac_sha256_hex(secret: str, value: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_api_token(prefix: str = "db_live_") -> Tuple[str, str]:
    """Generate a high-entropy API token with >= 256 bits of CSPRNG entropy.

    Returns (full_token, display_prefix). Full token is shown ONCE to user.
    """
    raw = secrets.token_urlsafe(32)  # 256 bits of entropy
    full_token = f"{prefix}{raw}"
    display_prefix = full_token[:16]
    return full_token, display_prefix


def generate_session_token() -> str:
    return secrets.token_urlsafe(36)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def generate_short_id(prefix: str = "", nbytes: int = 8) -> str:
    body = secrets.token_hex(nbytes)
    return f"{prefix}_{body}" if prefix else body


def generate_human_code(prefix: str = "DRN", length: int = 10) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    body = "".join(secrets.choice(alphabet) for _ in range(length))
    return f"{prefix}{body}"


# ---- RFC 6238 TOTP (2FA) ----
def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 2, step: int = 30) -> bool:
    cleaned = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(cleaned) != 6:
        return False
    now_step = int(time.time()) // step
    for delta in range(-window, window + 1):
        expected = _totp_at(secret_b32, now_step + delta)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def build_totp_uri(secret_b32: str, account_label: str, issuer: str = "DATARIN") -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{account_label}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def generate_backup_recovery_codes(count: int = 8) -> List[str]:
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]
