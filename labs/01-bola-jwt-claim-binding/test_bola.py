"""Tests proving BOLA on /vuln/points and strict isolation on /fixed/*."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("bola_app.py")
    spec = importlib.util.spec_from_file_location("lab01_bola_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


def test_vuln_allows_cross_account_bola_read() -> None:
    alice_token = lab.issue_jwt("user_101")
    resp = client.get(
        "/vuln/points",
        params={"customer_id": "user_202"},
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["customer_id"] == "user_202"
    assert resp.json()["points"] == 9850


def test_fixed_points_ignores_client_override_and_uses_jwt_sub() -> None:
    alice_token = lab.issue_jwt("user_101")
    resp = client.get(
        "/fixed/points",
        params={"customer_id": "user_202"},
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["customer_id"] == "user_101"
    assert resp.json()["name"] == "Alice"


def test_fixed_order_enforces_object_ownership() -> None:
    alice_token = lab.issue_jwt("user_101")
    headers = {"Authorization": f"Bearer {alice_token}"}

    own_order = client.get("/fixed/orders/5001", headers=headers)
    assert own_order.status_code == 200
    assert own_order.json()["owner_id"] == "user_101"

    bob_order = client.get("/fixed/orders/5002", headers=headers)
    assert bob_order.status_code == 404


def test_alg_none_jwt_is_rejected() -> None:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "user_202"}).encode()).rstrip(b"=").decode()
    forged = f"{header}.{payload}."

    resp = client.get("/fixed/points", headers={"Authorization": f"Bearer {forged}"})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "unsupported_algorithm"
