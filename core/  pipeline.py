"""
StegoShield / core/pipeline.py
==============================
STEP 5: connect every layer into two functions: hide() and reveal().

hide()   message -> SHA-256 -> AES-256-GCM -> MDC -> HMAC -> RSA signature -> LSB embed
reveal() LSB extract -> MDC -> RSA verify -> HMAC -> AES-256-GCM -> SHA-256 -> message

Reveal is the mirror image, and it STOPS at the first layer that fails.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from PIL import Image

from . import crypto_engine as ce
from . import packager, signature, stego
from .models import Check, NoHiddenDataError, StegoShieldError, VerificationFailed

MIN_PASSWORD_LEN = 8


@dataclass
class HideResult:
    cover: Image.Image
    stego: Image.Image
    resized: bool
    payload_bytes: int
    capacity_bytes: int
    bits_per_channel: int
    sha256_hex: str
    mdc_hex: str
    hmac_hex: str
    signed: bool
    fingerprint: Optional[str]
    metrics: dict
    steps: List[Check] = field(default_factory=list)


@dataclass
class RevealResult:
    message: str
    checks: List[Check]
    signed: bool
    signature_verified: bool
    fingerprint: Optional[str]


def max_message_bytes(cover: Image.Image, bits_per_channel: int = 1, signature_len: int = 0) -> int:
    """Largest message (in bytes) that fits once all security overhead is counted."""
    return max(0, stego.capacity_bytes(cover, bits_per_channel) - packager.FIXED_OVERHEAD - signature_len)


def hide(
    cover: Image.Image,
    message: str,
    password: str,
    private_key_pem: Optional[bytes] = None,
    key_passphrase: Optional[str] = None,
    bits_per_channel: int = 1,
) -> HideResult:
    if not message.strip():
        raise StegoShieldError("Write a message to hide.")
    if len(password) < MIN_PASSWORD_LEN:
        raise StegoShieldError(f"Use a password of at least {MIN_PASSWORD_LEN} characters.")

    steps: List[Check] = []
    cover_rgb, resized = stego.prepare_cover(cover)
    data = message.encode("utf-8")

    box, digest = ce.seal(data, password)
    steps.append(Check("SHA-256", True, f"Message fingerprint {digest.hex()[:16]}..."))
    steps.append(Check("AES-256-GCM", True, f"Encrypted {len(data)} B into {len(box.ciphertext)} B (key from PBKDF2, {ce.KDF_ITERATIONS:,} rounds)"))
    steps.append(Check("MDC", True, f"Modification code {box.mdc.hex()[:16]}..."))
    steps.append(Check("HMAC-SHA256", True, f"Authentication tag {box.tag.hex()[:16]}..."))

    body = packager.pack_body(box)
    sig, fp = b"", None
    if private_key_pem:
        sig = signature.sign(body, private_key_pem, key_passphrase)
        public_pem = signature.public_from_private(private_key_pem, key_passphrase)
        fp = signature.fingerprint(public_pem)
        steps.append(Check("RSA-PSS signature", True, f"{len(sig) * 8}-bit signature, key {fp[:23]}..."))
    else:
        steps.append(Check("RSA-PSS signature", None, "Not signed"))

    payload = packager.pack(box, sig)
    stego_key = ce.derive_stego_key(password)
    stego_img = stego.embed(cover_rgb, payload, stego_key, bits_per_channel)
    metrics = stego.quality_metrics(cover_rgb, stego_img)
    steps.append(Check("LSB steganography", True, f"{len(payload):,} B scattered over {metrics['changed_pixels']:,} pixels"))

    return HideResult(
        cover=cover_rgb, stego=stego_img, resized=resized, payload_bytes=len(payload),
        capacity_bytes=stego.capacity_bytes(cover_rgb, bits_per_channel) + stego.HEADER_BYTES,
        bits_per_channel=bits_per_channel, sha256_hex=digest.hex(), mdc_hex=box.mdc.hex(),
        hmac_hex=box.tag.hex(), signed=bool(sig), fingerprint=fp, metrics=metrics, steps=steps,
    )


def reveal(
    stego_img: Image.Image,
    password: str,
    public_key_pem: Optional[bytes] = None,
) -> RevealResult:
    checks: List[Check] = []

    # 1. find the payload
    try:
        payload, bpc = stego.extract(stego_img, ce.derive_stego_key(password))
    except NoHiddenDataError as exc:
        checks.append(Check("LSB extraction", False, str(exc)))
        raise VerificationFailed(str(exc), checks) from exc
    checks.append(Check("LSB extraction", True, f"{len(payload):,} B recovered ({bpc} bit/channel)"))

    # 2. parse it
    try:
        box, body, sig = packager.unpack(payload)
    except StegoShieldError as exc:
        checks.append(Check("Package structure", False, str(exc)))
        raise VerificationFailed(str(exc), checks) from exc
    checks.append(Check("Package structure", True, "Header, lengths and version are valid"))

    # 3. MDC: no password needed
    if not ce.verify_mdc(box):
        checks.append(Check("MDC", False, "The sealed box was modified after embedding"))
        raise VerificationFailed("Modification detected: the MDC does not match.", checks)
    checks.append(Check("MDC", True, "Sealed box is unmodified"))

    # 4. RSA signature
    fp = None
    verified = False
    if public_key_pem:
        fp = signature.fingerprint(public_key_pem)
        if not sig:
            checks.append(Check("RSA-PSS signature", False, "A sender key was given but the message is unsigned"))
            raise VerificationFailed("The message is unsigned, so the sender cannot be verified.", checks)
        if not signature.verify(body, sig, public_key_pem):
            checks.append(Check("RSA-PSS signature", False, "Signature does not match the sender's public key"))
            raise VerificationFailed("Forgery detected: the signature does not match the sender's key.", checks)
        verified = True
        checks.append(Check("RSA-PSS signature", True, f"Signed by key {fp[:23]}..."))
    else:
        detail = "Skipped: no sender public key provided" if sig else "Message is unsigned"
        checks.append(Check("RSA-PSS signature", None, detail))

    # 5-7. HMAC, AES-GCM, SHA-256
    message = ce.open_box(box, password, checks)
    return RevealResult(
        message=message.decode("utf-8", errors="replace"), checks=checks,
        signed=bool(sig), signature_verified=verified, fingerprint=fp,
    )
