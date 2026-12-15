"""API tests (Flask test client). Run with:  python -m pytest -q"""
import base64
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
from PIL import Image

from app import app

PASSWORD = "Correct-Horse-9!"


def png_bytes():
    rng = np.random.default_rng(5)
    x = np.linspace(0, 255, 300, dtype=np.uint8)
    base = np.stack([np.tile(x, (200, 1))] * 3, axis=2)
    noise = rng.integers(0, 10, base.shape, dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(np.clip(base.astype(int) + noise, 0, 255).astype(np.uint8)).save(buf, format="PNG")
    return buf.getvalue()


def from_data_url(url):
    return base64.b64decode(url.split(",", 1)[1])


def post(client, path, **fields):
    data = {k: (io.BytesIO(v), "x.png") if isinstance(v, bytes) else v for k, v in fields.items()}
    return client.post(path, data=data, content_type="multipart/form-data")


def test_page_is_served():
    r = app.test_client().get("/")
    assert r.status_code == 200 and b"StegoShield" in r.data
    assert b"/static/js/app.js" in r.data


def test_full_roundtrip_through_the_api():
    c = app.test_client()
    keys = post(c, "/api/keys", bits="2048").get_json()
    assert keys["ok"] and keys["fingerprint"].count(":") == 31

    hid = post(c, "/api/hide", cover=png_bytes(), message="Hello from the API", password=PASSWORD,
               bpc="1", sign="true", private_key=keys["private"]).get_json()
    assert hid["ok"] and hid["signed"] and len(hid["bands"]) == 16 and hid["metrics"]["max_change"] <= 1

    stego_png = from_data_url(hid["stego"])
    rev = post(c, "/api/reveal", image=stego_png, password=PASSWORD, public_key=keys["public"]).get_json()
    assert rev["ok"] and rev["message"] == "Hello from the API" and rev["signature_verified"]


def test_wrong_password_returns_the_failing_layer():
    c = app.test_client()
    hid = post(c, "/api/hide", cover=png_bytes(), message="secret", password=PASSWORD, sign="false").get_json()
    rev = post(c, "/api/reveal", image=from_data_url(hid["stego"]), password="Wrong-Password-1").get_json()
    assert rev["ok"] is False and rev["checks"][-1]["ok"] is False


def test_attack_endpoint():
    c = app.test_client()
    keys = post(c, "/api/keys", bits="2048").get_json()
    hid = post(c, "/api/hide", cover=png_bytes(), message="secret", password=PASSWORD,
               sign="true", private_key=keys["private"]).get_json()
    stego_png = from_data_url(hid["stego"])

    flip = post(c, "/api/attack", image=stego_png, password=PASSWORD, kind="flip").get_json()
    assert flip["outcome"] == "blocked" and flip["stopped_by"] == "MDC"

    fix = post(c, "/api/attack", image=stego_png, password=PASSWORD, kind="fix").get_json()
    assert fix["outcome"] == "blocked" and fix["stopped_by"] == "HMAC-SHA256"

    forge = post(c, "/api/attack", image=stego_png, password=PASSWORD, kind="forge", fake_text="Fake").get_json()
    assert forge["outcome"] == "undetected" and forge["message"] == "Fake"
    caught = post(c, "/api/attack", image=stego_png, password=PASSWORD, kind="forge",
                  fake_text="Fake", public_key=keys["public"]).get_json()
    assert caught["outcome"] == "blocked" and caught["stopped_by"] == "RSA-PSS signature"


def test_bad_input_gives_a_clean_400():
    c = app.test_client()
    r = post(c, "/api/hide", cover=b"not an image", message="x", password=PASSWORD)
    assert r.status_code == 400 and "not a readable image" in r.get_json()["error"]
    r = post(c, "/api/hide", cover=png_bytes(), message="x", password="short")
    assert r.status_code == 400
