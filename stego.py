"""
StegoShield / core/stego.py
===========================
STEP 4: hiding bytes inside pixels (LSB steganography).

Problem   : an encrypted blob still LOOKS like a secret. We want nobody to suspect it exists.
Core idea : every pixel colour is a number 0-255. Changing its last bit (the Least
            Significant Bit) shifts the colour by 1/255, which no eye can see.
            180 = 10110100  ->  181 = 10110101   (same colour to a human)
Result    : the payload is spread over pseudo-random pixels chosen by a password-derived
            key, so it is not a visible block in a corner and cannot be located without the key.

Stream hidden in the image:  "STGO"(4) | payload_length(4) | payload
"""
from __future__ import annotations

import math
from typing import Tuple

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image, ImageFilter, ImageOps

from .models import CapacityError, NoHiddenDataError, StegoShieldError

STEGO_MAGIC = b"STGO"
HEADER_BYTES = 8                 # magic(4) + length(4)
MAX_PIXELS = 6_000_000           # keeps the keyed pixel shuffle fast and memory-friendly
SUPPORTED_BPC = (1, 2)           # bits hidden per colour channel


# --------------------------------------------------------------------------- #
# Image preparation and capacity
# --------------------------------------------------------------------------- #
def prepare_cover(img: Image.Image, allow_resize: bool = True) -> Tuple[Image.Image, bool]:
    """Fix orientation, drop alpha, and shrink huge images. Returns (rgb_image, was_resized)."""
    img = ImageOps.exif_transpose(img).convert("RGB")
    w, h = img.size
    if w * h <= MAX_PIXELS:
        return img, False
    if not allow_resize:
        raise StegoShieldError(f"Image is too large ({w}x{h}). Maximum is {MAX_PIXELS:,} pixels.")
    scale = math.sqrt(MAX_PIXELS / (w * h))
    return img.resize((int(w * scale), int(h * scale)), Image.LANCZOS), True


def capacity_bytes(img: Image.Image, bits_per_channel: int = 1) -> int:
    """How many payload bytes fit (after the 8-byte stego header)."""
    w, h = img.size
    return max(0, (w * h * 3 * bits_per_channel) // 8 - HEADER_BYTES)


def _slot_order(n_slots: int, key: bytes) -> np.ndarray:
    """
    Key-dependent shuffle of every colour-channel position.
    An AES-256-CTR keystream gives one pseudo-random number per position; sorting the
    positions by those numbers gives a permutation that only the key holder can reproduce.
    (AES-CTR is used instead of numpy's RNG so results never depend on a numpy version.)
    """
    encryptor = Cipher(algorithms.AES(key), modes.CTR(b"\x00" * 16)).encryptor()
    stream = encryptor.update(b"\x00" * (4 * n_slots))
    randoms = np.frombuffer(stream, dtype=np.uint32)
    return np.argsort(randoms, kind="stable").astype(np.int64)


# --------------------------------------------------------------------------- #
# Embed / extract
# --------------------------------------------------------------------------- #
def embed(cover: Image.Image, payload: bytes, key: bytes, bits_per_channel: int = 1) -> Image.Image:
    if bits_per_channel not in SUPPORTED_BPC:
        raise StegoShieldError("bits_per_channel must be 1 or 2.")
    rgb, _ = prepare_cover(cover, allow_resize=False)
    arr = np.array(rgb, dtype=np.uint8)           # (h, w, 3) copy
    flat = arr.reshape(-1)                        # view: edits land in `arr`

    stream = STEGO_MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = np.unpackbits(np.frombuffer(stream, dtype=np.uint8))
    bits = np.pad(bits, (0, (-bits.size) % bits_per_channel))
    shifts = np.arange(bits_per_channel - 1, -1, -1, dtype=np.uint8)
    values = (bits.reshape(-1, bits_per_channel) << shifts).sum(axis=1).astype(np.uint8)

    if values.size > flat.size:
        raise CapacityError(
            f"Payload needs {len(stream):,} bytes but this image holds only "
            f"{capacity_bytes(rgb, bits_per_channel) + HEADER_BYTES:,}. Use a larger image."
        )

    idx = _slot_order(flat.size, key)[: values.size]
    clear_mask = np.uint8(0xFF ^ ((1 << bits_per_channel) - 1))
    flat[idx] = (flat[idx] & clear_mask) | values
    return Image.fromarray(arr)


def _read_bits(flat: np.ndarray, order: np.ndarray, n_bits: int, bpc: int):
    n_slots = -(-n_bits // bpc)
    if n_slots > order.size:
        return None
    vals = flat[order[:n_slots]] & ((1 << bpc) - 1)
    shifts = np.arange(bpc - 1, -1, -1, dtype=np.uint8)
    bits = ((vals[:, None] >> shifts) & 1).astype(np.uint8).reshape(-1)[:n_bits]
    return np.packbits(bits).tobytes()


def extract(stego_img: Image.Image, key: bytes) -> Tuple[bytes, int]:
    """Return (payload, bits_per_channel). Raises NoHiddenDataError if nothing valid is found."""
    rgb, _ = prepare_cover(stego_img, allow_resize=False)
    flat = np.array(rgb, dtype=np.uint8).reshape(-1)
    order = _slot_order(flat.size, key)

    for bpc in SUPPORTED_BPC:
        head = _read_bits(flat, order, HEADER_BYTES * 8, bpc)
        if head is None or head[:4] != STEGO_MAGIC:
            continue
        length = int.from_bytes(head[4:8], "big")
        if length == 0 or length > (order.size * bpc) // 8 - HEADER_BYTES:
            continue
        data = _read_bits(flat, order, (HEADER_BYTES + length) * 8, bpc)
        return data[HEADER_BYTES:], bpc

    raise NoHiddenDataError(
        "No StegoShield data found: wrong password, a different image, or the pixels were "
        "altered (for example by JPEG compression)."
    )


# --------------------------------------------------------------------------- #
# Quality metrics: "how invisible is it, really?"
# --------------------------------------------------------------------------- #
def quality_metrics(cover: Image.Image, stego_img: Image.Image) -> dict:
    a = np.asarray(cover.convert("RGB"), dtype=np.int16)
    b = np.asarray(stego_img.convert("RGB"), dtype=np.int16)
    diff = a - b
    mse = float(np.mean(diff.astype(np.float64) ** 2))
    psnr = float("inf") if mse == 0 else 10 * math.log10(255 ** 2 / mse)
    changed_px = int(np.count_nonzero(np.any(diff != 0, axis=2)))
    total_px = a.shape[0] * a.shape[1]
    return {
        "mse": mse,
        "psnr": psnr,
        "max_change": int(np.max(np.abs(diff))),
        "changed_pixels": changed_px,
        "changed_pct": 100.0 * changed_px / total_px,
    }


def difference_map(cover: Image.Image, stego_img: Image.Image) -> Image.Image:
    """Shows WHERE pixels changed: amber dots on dark (dilated so single pixels are visible)."""
    a = np.asarray(cover.convert("RGB"), dtype=np.int16)
    b = np.asarray(stego_img.convert("RGB"), dtype=np.int16)
    mask = (np.any(a != b, axis=2) * 255).astype(np.uint8)
    mask_img = Image.fromarray(mask).filter(ImageFilter.MaxFilter(5))
    m = np.asarray(mask_img) > 0
    out = np.zeros((*m.shape, 3), dtype=np.uint8)
    out[...] = (11, 20, 23)
    out[m] = (255, 181, 71)
    return Image.fromarray(out)
