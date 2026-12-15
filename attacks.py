"""
StegoShield / core/attacks.py
=============================
STEP 6: an attack lab. Prove each layer earns its place.

Every function takes a finished stego image and returns a tampered copy.
Run reveal() on the result and watch WHICH layer raises the alarm.
"""
from __future__ import annotations

import io
from dataclasses import replace

import numpy as np
from PIL import Image

from . import crypto_engine as ce
from . import packager, signature, stego


def _payload(img: Image.Image, password: str) -> bytes:
    payload, _ = stego.extract(img, ce.derive_stego_key(password))
    return payload


def jpeg_recompress(img: Image.Image, quality: int = 95) -> Image.Image:
    """Save as JPEG and reload, like a chat app or social network would. Destroys the LSBs."""
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=quality)
    return Image.open(io.BytesIO(buf.getvalue())).convert("RGB")


def lsb_noise(img: Image.Image, fraction: float = 0.02, seed: int = 7) -> Image.Image:
    """Randomise the last bit of a fraction of all pixels (a blind 'wipe' attack)."""
    arr = np.array(img.convert("RGB"), dtype=np.uint8)
    rng = np.random.default_rng(seed)
    hit = rng.random(arr.shape) < fraction
    arr[hit] = (arr[hit] & 0xFE) | rng.integers(0, 2, size=int(hit.sum()), dtype=np.uint8)
    return Image.fromarray(arr)


def flip_ciphertext_bit(img: Image.Image, password: str) -> Image.Image:
    """Attacker finds the payload and flips ONE ciphertext bit. MDC should notice."""
    payload = bytearray(_payload(img, password))
    payload[37 + 3] ^= 0x01                      # 37 = start of ciphertext
    return stego.embed(img, bytes(payload), ce.derive_stego_key(password))


def flip_and_fix_mdc(img: Image.Image, password: str) -> Image.Image:
    """
    Smarter attacker: flips a bit AND recomputes the unkeyed MDC.
    The MDC now passes, but the attacker cannot make a valid HMAC without the key.
    """
    box, _, sig = packager.unpack(_payload(img, password))
    ct = bytearray(box.ciphertext)
    ct[0] ^= 0x01
    forged = replace(box, ciphertext=bytes(ct), mdc=ce.compute_mdc(box.header + bytes(ct)))
    return stego.embed(img, packager.pack(forged, sig), ce.derive_stego_key(password))


def forge_message(img: Image.Image, password: str, fake_text: str) -> Image.Image:
    """
    Strongest attacker: KNOWS the password, so MDC, HMAC and GCM are all valid.
    Only the RSA signature can expose them, because they lack the sender's private key.
    """
    attacker_private, _ = signature.generate_keypair(2048)
    box, _ = ce.seal(fake_text.encode("utf-8"), password)
    sig = signature.sign(packager.pack_body(box), attacker_private)
    return stego.embed(img, packager.pack(box, sig), ce.derive_stego_key(password))
