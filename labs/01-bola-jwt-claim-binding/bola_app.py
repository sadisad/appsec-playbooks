"""Lab 01: Broken Object Level Authorization (BOLA) — Client-Supplied ID vs. JWT Claim Binding.

Demonstrates a common API flaw where an endpoint verifies that a Bearer JWT is valid,
but then resolves the target account from a caller-controlled query parameter (?customer_id=)
instead of binding authorization strictly to the verified JWT `sub` claim.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query

JWT_SECRET = "local-lab-demo-secret-do-not-use-in-prod"

# Synthetic in-memory records
CUSTOMER_POINTS: dict[str, dict[str, Any]] = {
    "user_101": {"customer_id": "user_101", "name": "Alice", "points": 1200, "tier": "silver"},
    "user_202": {"customer_id": "user_202", "name": "Bob", "points": 9850, "tier": "platinum"},
}

ORDERS: dict[int, dict[str, Any]] = {
    5001: {"order_id": 5001, "owner_id": "user_101", "item": "Coffee Subscription", "amount": 45000},
    5002: {"order_id": 5002, "owner_id": "user_202", "item": "Annual Pro Plan", "amount": 499000},
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def issue_jwt(sub: str, secret: str = JWT_SECRET) -> str:
    """Mint a minimal HS256 JWT for local lab testing."""
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url_encode(json.dumps({"sub": sub}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_jwt(authorization: str | None = Header(default=None)) -> str:
    """Strictly verify HS256 JWT signature and return the authenticated `sub` claim."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing_bearer_token")

    token = authorization.removeprefix("Bearer ").strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="malformed_token")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="invalid_encoding") from exc

    # Explicitly pin allowed algorithm — blocks `alg: none` and algorithm confusion
    if header.get("alg") != "HS256":
        raise HTTPException(status_code=401, detail="unsupported_algorithm")

    expected_sig = _b64url_encode(
        hmac.new(JWT_SECRET.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise HTTPException(status_code=401, detail="invalid_signature")

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise HTTPException(status_code=401, detail="missing_subject")
    return sub


app = FastAPI(title="Lab 01 — BOLA & JWT Claim Binding")


@app.get("/vuln/points")
def vuln_get_points(
    customer_id: str = Query(..., description="Untrusted client-supplied account ID"),
    _caller_sub: str = Depends(verify_jwt),
) -> dict[str, Any]:
    """VULNERABLE: verifies JWT validity, but queries using caller-supplied customer_id."""
    record = CUSTOMER_POINTS.get(customer_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"no points found for {customer_id}")
    return record


@app.get("/fixed/points")
def fixed_get_points(caller_sub: str = Depends(verify_jwt)) -> dict[str, Any]:
    """FIXED: derives identity exclusively from the verified JWT `sub` claim."""
    record = CUSTOMER_POINTS.get(caller_sub)
    if not record:
        raise HTTPException(status_code=404, detail="account_not_found")
    return record


@app.get("/fixed/orders/{order_id}")
def fixed_get_order(order_id: int, caller_sub: str = Depends(verify_jwt)) -> dict[str, Any]:
    """FIXED: enforces object-level ownership predicate against verified caller_sub."""
    order = ORDERS.get(order_id)
    if not order or order["owner_id"] != caller_sub:
        # Returning 404 prevents order_id existence enumeration across accounts
        raise HTTPException(status_code=404, detail="order_not_found")
    return order
