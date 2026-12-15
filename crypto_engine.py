"""
StegoShield / core/crypto_engine.py
===================================
STEP 1: the cryptographic heart.

Problem   : a secret must stay secret, and nobody may change it without being caught.
Core idea : wrap the message in independent layers; each layer stops a different attack.
Result    : a "sealed box" that is encrypted, fingerprinted and authenticated.

Layers in this file
  1. PBKDF2 + HKDF   password  ->  two unrelated 256-bit keys (one to encrypt, one to authenticate)
  2. SHA-256         fingerprint of the message (integrity check after decryption)
  3. AES-256-GCM     encryption + built-in authentication tag
  4. MDC             unkeyed hash of the sealed box (anyone can check "was it modified?")
  5. HMAC-SHA256     keyed tag over the sealed box (only password holders can create it)
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .models import Check, VerificationFailed

MAGIC = b"SSHD"          # marks a StegoShield package
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12           # 96-bit nonce is the standard size for GCM
DIGEST_LEN = 32          # SHA-256 output
KDF_ITERATIONS = 600_000  # OWASP-recommended work factor for PBKDF2-HMAC-SHA256


# --------------------------------------------------------------------------- #
# Small building blocks
# --------------------------------------------------------------------------- #
def sha256(data: bytes) -> bytes:
    """SHA-256 fingerprint. Change one bit of `data` and the output changes completely."""
    return hashlib.sha256(data).digest()


def compute_mdc(data: bytes) -> bytes:
    """
    Modification Detection Code: an UNKEYED hash over the sealed box.
    Anyone can recompute it, so it detects accidental damage (and sloppy attackers).
    A smart attacker can recompute it too, which is why HMAC exists as the next layer.
    """
    return hashlib.sha256(b"StegoShield/MDC" + data).digest()


def compute_hmac(mac_key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256: a fingerprint that needs the secret key to produce."""
    return hmac.new(mac_key, data, hashlib.sha256).digest()


def build_header(salt: bytes, nonce: bytes) -> bytes:
    """Public header: magic + version + salt + nonce. Also used as AES-GCM 'associated data'."""
    return MAGIC + bytes([VERSION]) + salt + nonce


def derive_keys(password: str, salt: bytes) -> Tuple[bytes, bytes]:
    """
    Turn a human password into two independent 256-bit keys.
    PBKDF2 makes password guessing slow; HKDF splits the result into separate keys
    so that the encryption key and the authentication key never overlap.
    """
    master = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=KDF_ITERATIONS
    ).derive(password.encode("utf-8"))

    def sub_key(label: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=label).derive(master)

    return sub_key(b"StegoShield/aes-256-gcm"), sub_key(b"StegoShield/hmac-sha256")


def derive_stego_key(password: str) -> bytes:
    """Key that decides WHICH pixels carry the secret (see stego.py)."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), b"StegoShield/pixel-order/v1", 100_000, dklen=32
    )


# --------------------------------------------------------------------------- #
# The sealed box
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SealedBox:
    salt: bytes
    nonce: bytes
    ciphertext: bytes
    mdc: bytes
    tag: bytes  # HMAC-SHA256

    @property
    def header(self) -> bytes:
        return build_header(self.salt, self.nonce)


def seal(message: bytes, password: str) -> Tuple[SealedBox, bytes]:
    """
    Encrypt + fingerprint + authenticate.  Returns (box, sha256_of_message).

    The SHA-256 digest travels INSIDE the encrypted envelope. If it were stored in the
    clear, an attacker could test guesses of the message against it offline.
    """
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    enc_key, mac_key = derive_keys(password, salt)

    digest = sha256(message)                                   # 1. fingerprint
    header = build_header(salt, nonce)
    ciphertext = AESGCM(enc_key).encrypt(nonce, digest + message, header)  # 2. encrypt
    mdc = compute_mdc(header + ciphertext)                     # 3. MDC (unkeyed)
    tag = compute_hmac(mac_key, header + ciphertext + mdc)     # 4. HMAC (keyed)
    return SealedBox(salt, nonce, ciphertext, mdc, tag), digest


def verify_mdc(box: SealedBox) -> bool:
    """Needs no password: 'is the box still exactly as it was sealed?'"""
    return hmac.compare_digest(compute_mdc(box.header + box.ciphertext), box.mdc)


def open_box(box: SealedBox, password: str, checks: List[Check]) -> bytes:
    """
    Verify HMAC -> decrypt (GCM) -> verify SHA-256.  Each step appends a Check.
    Raises VerificationFailed at the first layer that says no.
    """
    enc_key, mac_key = derive_keys(password, box.salt)

    expected = compute_hmac(mac_key, box.header + box.ciphertext + box.mdc)
    if not hmac.compare_digest(expected, box.tag):
        checks.append(Check("HMAC-SHA256", False, "Tag mismatch: wrong password or forged data"))
        raise VerificationFailed("Authentication failed: wrong password or forged data.", checks)
    checks.append(Check("HMAC-SHA256", True, "Authentication tag is valid"))

    try:
        inner = AESGCM(enc_key).decrypt(box.nonce, box.ciphertext, box.header)
    except InvalidTag as exc:
        checks.append(Check("AES-256-GCM", False, "GCM tag rejected the ciphertext"))
        raise VerificationFailed("AES-GCM rejected the ciphertext.", checks) from exc
    checks.append(Check("AES-256-GCM", True, "Decrypted and GCM tag verified"))

    digest, message = inner[:DIGEST_LEN], inner[DIGEST_LEN:]
    if not hmac.compare_digest(sha256(message), digest):
        checks.append(Check("SHA-256", False, "Message hash does not match"))
        raise VerificationFailed("SHA-256 integrity check failed.", checks)
    checks.append(Check("SHA-256", True, "Message hash matches: " + digest.hex()[:16] + "..."))
    return message
