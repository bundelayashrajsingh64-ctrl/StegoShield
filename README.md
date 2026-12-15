# StegoShield

Cryptographic image steganography. Hide an encrypted, signed message inside an ordinary image, then prove nobody has touched it.

| Requirement | Where it lives |
|---|---|
| SHA-256 (hashing, integrity) | `core/crypto_engine.py` |
| MDC (modification detection) | `core/crypto_engine.py` |
| HMAC-SHA256 (message authentication) | `core/crypto_engine.py` |
| AES-256-GCM (encryption) | `core/crypto_engine.py` |
| LSB steganography (keyed, scattered) | `core/stego.py` |
| RSA digital signature (RSA-PSS, SHA-256) | `core/signature.py` |

## Run it

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Your browser opens at http://127.0.0.1:5000. Press Ctrl+C in the terminal to stop.
If port 5000 is busy: `$env:PORT=5001` then `python app.py`.

Run the tests (15 should pass): `python -m pytest -q`

## Project layout

```
app.py                 Flask server and JSON API
templates/index.html   page markup
static/css/style.css   the glass dashboard design
static/js/app.js       interface logic (no framework)
core/                  all cryptography, independent of the web layer
  models.py  crypto_engine.py  packager.py  signature.py  stego.py  pipeline.py  attacks.py
tests/                 test_core.py (crypto) and test_api.py (server)
```

## Build order

1. `core/models.py` shared errors and the `Check` record
2. `core/crypto_engine.py` keys, SHA-256, AES-256-GCM, MDC, HMAC
3. `core/packager.py` the exact byte layout that gets hidden
4. `core/signature.py` RSA-PSS sign and verify
5. `core/stego.py` keyed LSB embed and extract
6. `core/pipeline.py` `hide()` and `reveal()`
7. `core/attacks.py` tamper with an image to prove each layer works
8. `app.py`, then the front end in `templates/` and `static/`

## How it works

```
SEND     message -> SHA-256 -> AES-256-GCM -> MDC -> HMAC -> RSA sign -> LSB embed -> PNG
RECEIVE  PNG -> LSB extract -> MDC -> RSA verify -> HMAC -> AES-256-GCM -> SHA-256 -> message
```

## 3-minute demo

1. Keys: generate a 3072-bit key pair.
2. Hide: upload a photo, write a message, set a password, press Encrypt and hide. Switch the viewer to "Changed pixels".
3. Reveal: use the image you just made, tick "My key", read the verification ladder.
4. Attack lab: run "Flip one ciphertext bit" (MDC stops it), "Flip a bit and repair the MDC" (HMAC stops it), then "Forge a message" twice: with "Skip" it slips through, with "My key" the RSA signature stops it.

## Honest limits

- LSB data survives only lossless formats such as PNG. JPEG, resizing and filters destroy it.
- AES-GCM already authenticates; HMAC and MDC are deliberate extra layers so each requirement is demonstrable.
- Keys live in the browser tab only. Download them to reuse them.
- Educational build, not independently audited.
