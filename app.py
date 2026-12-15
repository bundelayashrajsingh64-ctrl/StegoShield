"""
StegoShield / app.py
====================
STEP 7: the server.   Run with:   python app.py

The crypto lives in core/ and knows nothing about the web. This file only does three jobs:
  1. serve the page            GET  /
  2. receive form data         POST /api/...
  3. call core/ and return JSON

API
  POST /api/keys     generate an RSA key pair
  POST /api/hide     cover image + message + password (+ signing key)  ->  stego image
  POST /api/reveal   stego image + password (+ sender public key)      ->  verified message
  POST /api/attack   tamper with a stego image, then try to reveal it
"""
from __future__ import annotations

import base64
import io
import os
import threading
import webbrowser

import numpy as np
from flask import Flask, jsonify, render_template, request
from PIL import Image, UnidentifiedImageError
from werkzeug.exceptions import HTTPException

from core import attacks, packager, pipeline, signature, stego
from core import crypto_engine as ce
from core.models import StegoShieldError, VerificationFailed

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 30 * 1024 * 1024  # 30 MB uploads

SIG_BYTES_ESTIMATE = 384  # size of a 3072-bit RSA signature, used for the live capacity meter


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def data_url(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def read_image(field: str) -> Image.Image:
    upload = request.files.get(field)
    if upload is None:
        raise StegoShieldError("No image was uploaded.")
    try:
        img = Image.open(io.BytesIO(upload.read()))
        img.load()
        return img
    except (UnidentifiedImageError, OSError) as exc:
        raise StegoShieldError("That file is not a readable image.") from exc


def text(name: str, default: str = "") -> str:
    return request.form.get(name) or default


def pem(name: str):
    value = request.form.get(name)
    return value.encode("utf-8") if value and value.strip() else None


def number(name: str, default: int) -> int:
    try:
        return int(request.form.get(name, default))
    except (TypeError, ValueError):
        return default


def band_counts(cover: Image.Image, stego_img: Image.Image, bands: int = 16):
    """Changed pixels per vertical band (left to right): shows the message is spread evenly."""
    a = np.asarray(cover.convert("RGB"))
    b = np.asarray(stego_img.convert("RGB"))
    mask = np.any(a != b, axis=2)
    return [int(part.sum()) for part in np.array_split(mask, bands, axis=1)]


def checks_json(checks):
    return [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in checks]


# --------------------------------------------------------------------------- #
# Pages and errors
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    config = {
        "fixedOverhead": packager.FIXED_OVERHEAD,
        "maxPixels": stego.MAX_PIXELS,
        "headerBytes": stego.HEADER_BYTES,
        "sigBytes": SIG_BYTES_ESTIMATE,
        "minPassword": pipeline.MIN_PASSWORD_LEN,
        "kdfRounds": ce.KDF_ITERATIONS,
        "overhead": packager.FIXED_OVERHEAD,
    }
    return render_template("index.html", cfg=config)


@app.errorhandler(StegoShieldError)
def handle_stegoshield_error(exc):
    return jsonify(ok=False, error=str(exc)), 400


@app.errorhandler(HTTPException)
def handle_http_error(exc):
    return jsonify(ok=False, error=exc.description), exc.code


@app.errorhandler(Exception)
def handle_unexpected(exc):
    app.logger.exception(exc)
    return jsonify(ok=False, error="Something went wrong on the server. Check the terminal for details."), 500


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
@app.post("/api/keys")
def api_keys():
    bits = number("bits", 3072)
    passphrase = text("passphrase") or None
    private_pem, public_pem = signature.generate_keypair(bits, passphrase)
    return jsonify(
        ok=True, bits=bits, locked=bool(passphrase),
        private=private_pem.decode("ascii"), public=public_pem.decode("ascii"),
        fingerprint=signature.fingerprint(public_pem),
    )


@app.post("/api/hide")
def api_hide():
    cover = read_image("cover")
    sign = text("sign") == "true"
    private_key = pem("private_key") if sign else None
    if sign and private_key is None:
        raise StegoShieldError("Signing is on, but no private key was provided.")

    res = pipeline.hide(
        cover, text("message"), text("password"),
        private_key_pem=private_key,
        key_passphrase=text("key_passphrase") or None,
        bits_per_channel=number("bpc", 1),
    )
    m = res.metrics
    return jsonify(
        ok=True,
        cover=data_url(res.cover),
        stego=data_url(res.stego),
        diff=data_url(stego.difference_map(res.cover, res.stego)),
        resized=res.resized,
        size=list(res.cover.size),
        bands=band_counts(res.cover, res.stego),
        metrics={
            "psnr": None if m["psnr"] == float("inf") else round(m["psnr"], 2),
            "changed_pixels": m["changed_pixels"],
            "changed_pct": round(m["changed_pct"], 4),
            "max_change": m["max_change"],
        },
        payload_bytes=res.payload_bytes,
        capacity_bytes=res.capacity_bytes,
        signed=res.signed,
        fingerprint=res.fingerprint,
        sha256=res.sha256_hex, mdc=res.mdc_hex, hmac=res.hmac_hex,
        steps=checks_json(res.steps),
    )


@app.post("/api/reveal")
def api_reveal():
    img = read_image("image")
    try:
        result = pipeline.reveal(img, text("password"), pem("public_key"))
    except VerificationFailed as exc:
        return jsonify(ok=False, error=str(exc), checks=checks_json(exc.checks))
    return jsonify(
        ok=True, message=result.message, checks=checks_json(result.checks),
        signed=result.signed, signature_verified=result.signature_verified,
        fingerprint=result.fingerprint,
    )


ATTACKS = {
    "noise": lambda img, pw, fake, frac: attacks.lsb_noise(img, frac),
    "jpeg": lambda img, pw, fake, frac: attacks.jpeg_recompress(img),
    "flip": lambda img, pw, fake, frac: attacks.flip_ciphertext_bit(img, pw),
    "fix": lambda img, pw, fake, frac: attacks.flip_and_fix_mdc(img, pw),
    "forge": lambda img, pw, fake, frac: attacks.forge_message(img, pw, fake),
}


@app.post("/api/attack")
def api_attack():
    img = read_image("image")
    kind, password = text("kind"), text("password")
    if kind not in ATTACKS:
        raise StegoShieldError("Unknown attack.")
    if not password:
        raise StegoShieldError("Enter the password that was used when hiding.")

    try:
        fraction = min(0.25, max(0.001, float(text("fraction", "0.02"))))
    except ValueError:
        fraction = 0.02
    attacked = ATTACKS[kind](img, password, text("fake_text") or "Forged message", fraction)
    out = {"ok": True, "attacked": data_url(attacked)}
    try:
        result = pipeline.reveal(attacked, password, pem("public_key"))
        out.update(outcome="undetected", message=result.message, checks=checks_json(result.checks),
                   signature_verified=result.signature_verified)
    except VerificationFailed as exc:
        out.update(outcome="blocked", stopped_by=exc.checks[-1].name, error=str(exc),
                   checks=checks_json(exc.checks))
    return jsonify(out)


# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    url = f"http://127.0.0.1:{port}"
    print(f"\n  StegoShield is running at {url}\n  Press Ctrl+C to stop.\n")
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=port, debug=False)
