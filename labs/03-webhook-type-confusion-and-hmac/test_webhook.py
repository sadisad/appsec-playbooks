"""Tests proving JSON type-confusion 500 on /vuln/webhooks/payment and strict 400/401/200 handling on /fixed."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("webhook_app.py")
    spec = importlib.util.spec_from_file_location("lab03_webhook_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app, raise_server_exceptions=False)


def test_vuln_webhook_crashes_with_500_on_array_signature() -> None:
    resp = client.post(
        "/vuln/webhooks/payment",
        json={"order_id": "ORD-1", "status_code": "200", "gross_amount": "100.00", "signature_key": ["x"]},
    )
    assert resp.status_code == 500


def test_fixed_webhook_rejects_non_string_types_cleanly_with_400() -> None:
    for bad_sig in (["x"], 12345, {"a": 1}, True, None):
        resp = client.post(
            "/fixed/webhooks/payment",
            json={"order_id": "ORD-1", "status_code": "200", "gross_amount": "100.00", "signature_key": bad_sig},
        )
        assert resp.status_code == 400
        assert resp.json()["detail"] == "invalid_field_types"


def test_fixed_webhook_rejects_forged_string_signature_with_401() -> None:
    resp = client.post(
        "/fixed/webhooks/payment",
        json={"order_id": "ORD-1", "status_code": "200", "gross_amount": "100.00", "signature_key": "deadbeef"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "invalid_signature"


def test_fixed_webhook_accepts_valid_signature() -> None:
    sig = lab.compute_signature("ORD-1", "200", "100.00")
    resp = client.post(
        "/fixed/webhooks/payment",
        json={"order_id": "ORD-1", "status_code": "200", "gross_amount": "100.00", "signature_key": sig},
    )
    assert resp.status_code == 200
    assert resp.json() == {"status": "accepted", "order_id": "ORD-1"}
