"""Run with:  python -m pytest -q"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import pytest
from PIL import Image

from core import attacks, pipeline, signature
from core.models import CapacityError, VerificationFailed

PASSWORD = "Correct-Horse-9!"
MESSAGE = "Meet at the old library at 21:00. Bring the blue folder. नमस्ते 🔐"


@pytest.fixture(scope="module")
def cover():
    rng = np.random.default_rng(1)
    x = np.linspace(0, 255, 320, dtype=np.uint8)
    base = np.stack([np.tile(x, (240, 1)), np.tile(x[::-1], (240, 1)), np.tile(x[:240, None], (1, 320))], axis=2)
    noise = rng.integers(0, 12, base.shape, dtype=np.uint8)
    return Image.fromarray(np.clip(base.astype(int) + noise, 0, 255).astype(np.uint8))


@pytest.fixture(scope="module")
def keys():
    return signature.generate_keypair(2048)


def test_roundtrip_unsigned(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    out = pipeline.reveal(res.stego, PASSWORD)
    assert out.message == MESSAGE and not out.signed
    assert [c.ok for c in out.checks if c.name == "SHA-256"] == [True]


def test_roundtrip_signed(cover, keys):
    priv, pub = keys
    res = pipeline.hide(cover, MESSAGE, PASSWORD, private_key_pem=priv)
    out = pipeline.reveal(res.stego, PASSWORD, public_key_pem=pub)
    assert out.message == MESSAGE and out.signature_verified


def test_two_bits_per_channel(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD, bits_per_channel=2)
    assert pipeline.reveal(res.stego, PASSWORD).message == MESSAGE


def test_invisible(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    assert res.metrics["max_change"] <= 1 and res.metrics["psnr"] > 60


def test_wrong_password(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    with pytest.raises(VerificationFailed):
        pipeline.reveal(res.stego, "Totally-Wrong-1")


def test_bitflip_caught_by_mdc(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    bad = attacks.flip_ciphertext_bit(res.stego, PASSWORD)
    with pytest.raises(VerificationFailed) as e:
        pipeline.reveal(bad, PASSWORD)
    assert e.value.checks[-1].name == "MDC"


def test_fixed_mdc_caught_by_hmac(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    bad = attacks.flip_and_fix_mdc(res.stego, PASSWORD)
    with pytest.raises(VerificationFailed) as e:
        pipeline.reveal(bad, PASSWORD)
    assert e.value.checks[-1].name == "HMAC-SHA256"


def test_forgery_caught_by_signature(cover, keys):
    priv, pub = keys
    res = pipeline.hide(cover, MESSAGE, PASSWORD, private_key_pem=priv)
    bad = attacks.forge_message(res.stego, PASSWORD, "Cancel everything.")
    assert pipeline.reveal(bad, PASSWORD).message == "Cancel everything."   # without a key: looks fine
    with pytest.raises(VerificationFailed) as e:
        pipeline.reveal(bad, PASSWORD, public_key_pem=pub)                  # with the key: exposed
    assert e.value.checks[-1].name == "RSA-PSS signature"


def test_jpeg_destroys_payload(cover):
    res = pipeline.hide(cover, MESSAGE, PASSWORD)
    with pytest.raises(VerificationFailed):
        pipeline.reveal(attacks.jpeg_recompress(res.stego), PASSWORD)


def test_capacity_error():
    tiny = Image.new("RGB", (20, 20), (90, 120, 200))
    with pytest.raises(CapacityError):
        pipeline.hide(tiny, "x" * 500, PASSWORD)
