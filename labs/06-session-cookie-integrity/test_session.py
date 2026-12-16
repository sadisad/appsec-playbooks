"""Regression tests for Lab 06: arbitrary session sealing vs. credential-backed session creation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("session_app.py")
    spec = importlib.util.spec_from_file_location("lab06_session_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()


def test_insecure_session_route_seals_arbitrary_identity() -> None:
    client = TestClient(lab.app)
    resp = client.post(
        "/vuln/api/session",
        json={"is_logged_in": True, "user_id": "u_admin", "role": "admin"},
    )
    assert resp.status_code == 200

    acct = client.get("/account")
    assert acct.status_code == 200
    assert acct.json() == {"user_id": "u_admin", "role": "admin"}


def test_hardened_session_route_enforces_origin_and_credentials() -> None:
    client = TestClient(lab.app)

    # Cross-origin request is blocked
    bad_origin = client.post(
        "/fixed/api/session",
        headers={"Origin": "https://untrusted.example"},
        json={"email": "alice@example.test", "password": "correct-demo-password"},
    )
    assert bad_origin.status_code == 403

    # Wrong password is rejected
    bad_pw = client.post(
        "/fixed/api/session",
        headers={"Origin": lab.ALLOWED_ORIGIN},
        json={"email": "alice@example.test", "password": "wrong-password"},
    )
    assert bad_pw.status_code == 401

    # Valid credentials + trusted Origin seal only server-derived claims
    ok = client.post(
        "/fixed/api/session",
        headers={"Origin": lab.ALLOWED_ORIGIN},
        json={"email": "alice@example.test", "password": "correct-demo-password"},
    )
    assert ok.status_code == 200
    cookie_val = ok.cookies.get("app_session")
    assert cookie_val

    acct = client.get("/account", headers={"Cookie": f"app_session={cookie_val}"})
    assert acct.status_code == 200
    assert acct.json() == {"user_id": "u_101", "role": "member"}
