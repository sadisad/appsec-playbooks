"""Regression tests for Lab 05: server-side OTP generation, phone binding, and HMAC-signed tokens."""

from __future__ import annotations

import base64
import importlib.util
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("otp_token_app.py")
    spec = importlib.util.spec_from_file_location("lab05_otp_token_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


def test_insecure_flow_accepts_client_otp_and_rebinds_phone() -> None:
    init = client.post("/vuln/otp/init", json={"session_id": "sid-1", "otp": "123456", "phone": "+62000000001"})
    assert init.status_code == 200

    # Caller rebinds phone during verify using the OTP they chose themselves
    verify = client.post("/vuln/otp/verify", json={"session_id": "sid-1", "otp": "123456", "phone": "+62000000999"})
    assert verify.status_code == 200
    decoded = base64.b64decode(verify.json()["token"]).decode("utf-8")
    assert decoded.startswith("+62000000999:sid-1:")


def test_hardened_flow_rejects_phone_rebinding_and_replay() -> None:
    init = client.post("/fixed/otp/init", json={"phone": "+62000000001"})
    assert init.status_code == 200
    cid = init.json()["challenge_id"]
    otp = init.json()["debug_out_of_band_otp"]

    # Attempting to verify with a different phone fails
    mismatch = client.post("/fixed/otp/verify", json={"challenge_id": cid, "otp": otp, "phone": "+62000000999"})
    assert mismatch.status_code == 401
    assert mismatch.json()["detail"] == "phone_mismatch"

    # Correct phone + server-issued OTP succeeds and returns an HMAC-signed token
    ok = client.post("/fixed/otp/verify", json={"challenge_id": cid, "otp": otp, "phone": "+62000000001"})
    assert ok.status_code == 200
    token = ok.json()["token"]
    claims = lab.verify_signed_token(token)
    assert claims["sub"] == "+62000000001"

    # Replaying the consumed challenge is rejected
    replay = client.post("/fixed/otp/verify", json={"challenge_id": cid, "otp": otp, "phone": "+62000000001"})
    assert replay.status_code == 401
