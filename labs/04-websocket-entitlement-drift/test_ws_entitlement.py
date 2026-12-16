"""Tests verifying HTTP paywall, WebSocket Origin/auth negative controls, entitlement leak, and fix."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


def _load_lab_module():
    path = Path(__file__).with_name("ws_entitlement_app.py")
    spec = importlib.util.spec_from_file_location("lab04_ws_entitlement_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


def test_http_endpoint_blocks_basic_user_with_402() -> None:
    resp = client.get("/api/foreign-flow", headers={"Cookie": "sessionid=sess_basic_user"})
    assert resp.status_code == 402
    assert resp.json()["detail"] == "premium_required"

    pro_resp = client.get("/api/foreign-flow", headers={"Cookie": "sessionid=sess_premium_user"})
    assert pro_resp.status_code == 200
    assert "foreign_buy" in pro_resp.json()["prices"]["ACME"]


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": lab.ALLOWED_ORIGIN},  # missing session cookie
        {"Origin": "https://evil.example", "Cookie": "sessionid=sess_basic_user"},  # foreign Origin
        {"Origin": "null", "Cookie": "sessionid=sess_basic_user"},  # null Origin
        {"Cookie": "sessionid=sess_basic_user"},  # missing Origin
    ],
)
def test_ws_negative_controls_reject_invalid_handshakes(headers: dict[str, str]) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/fixed/ws/live-prices", headers=headers) as ws:
            ws.receive_json()


def test_vuln_ws_leaks_premium_fields_to_basic_user() -> None:
    headers = {"Origin": lab.ALLOWED_ORIGIN, "Cookie": "sessionid=sess_basic_user"}
    with client.websocket_connect("/vuln/ws/live-prices", headers=headers) as ws:
        frame = ws.receive_json()
    assert frame["tier"] == "basic"
    assert "foreign_buy" in frame["prices"]["ACME"]
    assert "bid_volume" in frame["prices"]["ACME"]


def test_fixed_ws_strips_premium_fields_for_basic_and_allows_premium() -> None:
    basic_headers = {"Origin": lab.ALLOWED_ORIGIN, "Cookie": "sessionid=sess_basic_user"}
    with client.websocket_connect("/fixed/ws/live-prices", headers=basic_headers) as ws:
        basic_frame = ws.receive_json()

    assert set(basic_frame["prices"]["ACME"].keys()) == {"price", "change_pct", "volume"}
    assert "foreign_buy" not in basic_frame["prices"]["ACME"]

    pro_headers = {"Origin": lab.ALLOWED_ORIGIN, "Cookie": "sessionid=sess_premium_user"}
    with client.websocket_connect("/fixed/ws/live-prices", headers=pro_headers) as ws:
        pro_frame = ws.receive_json()

    assert "foreign_buy" in pro_frame["prices"]["ACME"]
    assert "bid_volume" in pro_frame["prices"]["ACME"]
