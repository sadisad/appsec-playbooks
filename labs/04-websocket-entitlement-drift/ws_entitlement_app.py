"""Lab 04: Cross-Protocol Authorization Drift (HTTP Paywall vs. WebSocket Consumer).

Modeled on a real architectural pattern: HTTP endpoints properly gate premium data
with tier checks (402 Payment Required), and the WebSocket handshake enforces both
authentication and strict same-origin checks (403), YET the WebSocket consumer
forgets to apply the subscription entitlement policy when pushing market snapshots.
"""

from __future__ import annotations

from typing import Any

from fastapi import Cookie, FastAPI, HTTPException, WebSocket

ALLOWED_ORIGIN = "https://app.example.test"

# Synthetic session -> user profile map
SESSIONS: dict[str, dict[str, str]] = {
    "sess_basic_user": {"username": "basic_tester", "tier": "basic"},
    "sess_premium_user": {"username": "pro_tester", "tier": "premium"},
}

MARKET_SNAPSHOT: dict[str, dict[str, Any]] = {
    "ACME": {
        "price": 1520,
        "change_pct": 1.33,
        "volume": 482000,
        # Premium-only fields:
        "bid_volume": 120000,
        "offer_volume": 95000,
        "foreign_buy": 840000000,
        "foreign_sell": 310000000,
    }
}

BASIC_FIELDS = ("price", "change_pct", "volume")


def project_snapshot_for_user(user: dict[str, str], snapshot: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Shared entitlement policy used across BOTH HTTP views and WebSocket consumers."""
    if user["tier"] == "premium":
        return snapshot
    return {
        symbol: {k: v for k, v in data.items() if k in BASIC_FIELDS}
        for symbol, data in snapshot.items()
    }


def _authenticate_ws(websocket: WebSocket) -> dict[str, str] | None:
    """Enforce session cookie AND strict Origin allowlist prior to WebSocket accept()."""
    origin = websocket.headers.get("origin")
    sessionid = websocket.cookies.get("sessionid")
    if origin != ALLOWED_ORIGIN:
        return None
    if not sessionid or sessionid not in SESSIONS:
        return None
    return SESSIONS[sessionid]


app = FastAPI(title="Lab 04 — Cross-Protocol WebSocket Entitlement Drift")


@app.get("/api/foreign-flow")
def http_foreign_flow(sessionid: str | None = Cookie(default=None)) -> dict[str, Any]:
    """HTTP route enforces BOTH authentication and premium tier entitlement."""
    if not sessionid or sessionid not in SESSIONS:
        raise HTTPException(status_code=401, detail="authentication_required")
    user = SESSIONS[sessionid]
    if user["tier"] != "premium":
        raise HTTPException(status_code=402, detail="premium_required")
    return {"market": "DEMO", "prices": MARKET_SNAPSHOT}


@app.websocket("/vuln/ws/live-prices")
async def vuln_ws_live_prices(websocket: WebSocket) -> None:
    """VULNERABLE: verifies auth + Origin, but broadcasts unfiltered premium fields to basic users."""
    user = _authenticate_ws(websocket)
    if user is None:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    # Missing entitlement projection — basic accounts receive foreign_buy/foreign_sell/order-book depth
    await websocket.send_json({"type": "batch", "tier": user["tier"], "prices": MARKET_SNAPSHOT})
    await websocket.close()


@app.websocket("/fixed/ws/live-prices")
async def fixed_ws_live_prices(websocket: WebSocket) -> None:
    """FIXED: applies shared entitlement projection before pushing any frame."""
    user = _authenticate_ws(websocket)
    if user is None:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    filtered = project_snapshot_for_user(user, MARKET_SNAPSHOT)
    await websocket.send_json({"type": "batch", "tier": user["tier"], "prices": filtered})
    await websocket.close()
