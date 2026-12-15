"""
StegoShield / core/packager.py
==============================
STEP 2: one flat byte-string to hide.

Problem   : the image can only hide ONE stream of bytes, but we have many parts.
Core idea : fix an exact layout so the receiver can cut the stream back into parts.
Result    : pack() / unpack() convert a SealedBox (+ optional signature) <-> bytes.

Layout (big-endian)
    magic(4) | version(1) | salt(16) | nonce(12)          <- header  (public)
    ct_len(4) | ciphertext(ct_len)                         <- AES-256-GCM output
    mdc(32) | hmac(32)                                     <- detection + authentication
    sig_len(2) | signature(sig_len)                        <- RSA-PSS (sig_len = 0 if unsigned)

The RSA signature covers everything BEFORE sig_len (that part is called the "body").
"""
from __future__ import annotations

import struct
from typing import Tuple

from .crypto_engine import MAGIC, NONCE_LEN, SALT_LEN, VERSION, SealedBox
from .models import StegoShieldError

# header(33) + ct_len(4) + sha256 inside ciphertext(32) + GCM tag(16) + mdc(32) + hmac(32) + sig_len(2)
FIXED_OVERHEAD = (4 + 1 + SALT_LEN + NONCE_LEN) + 4 + 32 + 16 + 32 + 32 + 2


def pack_body(box: SealedBox) -> bytes:
    """Everything the signature will cover."""
    return box.header + struct.pack(">I", len(box.ciphertext)) + box.ciphertext + box.mdc + box.tag


def pack(box: SealedBox, signature: bytes = b"") -> bytes:
    return pack_body(box) + struct.pack(">H", len(signature)) + signature


def unpack(blob: bytes) -> Tuple[SealedBox, bytes, bytes]:
    """Return (box, body, signature). Raises StegoShieldError on a malformed package."""
    try:
        if blob[:4] != MAGIC:
            raise StegoShieldError("Not a StegoShield package (bad magic).")
        if blob[4] != VERSION:
            raise StegoShieldError(f"Unsupported package version {blob[4]}.")
        pos = 5
        salt = blob[pos:pos + SALT_LEN]; pos += SALT_LEN
        nonce = blob[pos:pos + NONCE_LEN]; pos += NONCE_LEN
        (ct_len,) = struct.unpack(">I", blob[pos:pos + 4]); pos += 4
        ciphertext = blob[pos:pos + ct_len]; pos += ct_len
        mdc = blob[pos:pos + 32]; pos += 32
        tag = blob[pos:pos + 32]; pos += 32
        body_end = pos
        (sig_len,) = struct.unpack(">H", blob[pos:pos + 2]); pos += 2
        signature = blob[pos:pos + sig_len]; pos += sig_len
    except (struct.error, IndexError) as exc:
        raise StegoShieldError("Package is truncated or corrupted.") from exc

    if len(ciphertext) != ct_len or len(mdc) != 32 or len(tag) != 32 or len(signature) != sig_len:
        raise StegoShieldError("Package is truncated or corrupted.")
    return SealedBox(salt, nonce, ciphertext, mdc, tag), blob[:body_end], signature
