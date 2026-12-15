"""
StegoShield / core/signature.py
===============================
STEP 3: RSA digital signatures (who sent it?).

Problem   : HMAC and AES use a SHARED password. Anyone who knows it could have written the
            message. We need proof that one specific person did.
Core idea : sign with a PRIVATE key (only the sender has it); anyone can verify with the
            matching PUBLIC key.  Like a wax seal: easy to check, impossible to copy.
Result    : RSA-PSS with SHA-256, the modern recommended RSA signature scheme.
"""
from __future__ import annotations

from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .crypto_engine import sha256
from .models import StegoShieldError

KEY_SIZES = (2048, 3072, 4096)


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def generate_keypair(bits: int = 3072, passphrase: Optional[str] = None) -> Tuple[bytes, bytes]:
    """Return (private_pem, public_pem). The private key can be locked with a passphrase."""
    if bits not in KEY_SIZES:
        raise StegoShieldError(f"Key size must be one of {KEY_SIZES}.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    protection = (
        serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
        if passphrase else serialization.NoEncryption()
    )
    private_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem


def _load_private(pem: bytes, passphrase: Optional[str]) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(
            pem, password=passphrase.encode("utf-8") if passphrase else None
        )
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise StegoShieldError(
            "Could not read the private key. Check the passphrase and that it is an RSA PEM file."
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise StegoShieldError("The private key must be an RSA key.")
    return key


def _load_public(pem: bytes) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise StegoShieldError("Could not read the public key (expected an RSA PEM file).") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise StegoShieldError("The public key must be an RSA key.")
    return key


def public_from_private(private_pem: bytes, passphrase: Optional[str] = None) -> bytes:
    return _load_private(private_pem, passphrase).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def sign(data: bytes, private_pem: bytes, passphrase: Optional[str] = None) -> bytes:
    """RSA-PSS / SHA-256 signature of `data`."""
    return _load_private(private_pem, passphrase).sign(data, _pss(), hashes.SHA256())


def verify(data: bytes, signature: bytes, public_pem: bytes) -> bool:
    """True only if `signature` was made over exactly `data` by the matching private key."""
    try:
        _load_public(public_pem).verify(signature, data, _pss(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def fingerprint(public_pem: bytes) -> str:
    """Human-comparable key ID: SHA-256 of the DER-encoded public key, as AB:CD:... pairs."""
    der = _load_public(public_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    hex_ = sha256(der).hex().upper()
    return ":".join(hex_[i:i + 2] for i in range(0, len(hex_), 2))


def key_bits(public_pem: bytes) -> int:
    return _load_public(public_pem).key_size
