"""Lab 03: Payment Webhook JSON Type Confusion & Constant-Time Signature Verification.

Demonstrates how a webhook handler that checks signature presence without validating
JSON field types crashes with an unhandled HTTP 500 when given non-string inputs
(e.g., `signature_key: ["x"]`), alongside a hardened handler using Pydantic StrictStr
and constant-time `hmac.compare_digest`.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, StrictStr, ValidationError

WEBHOOK_SERVER_KEY = "demo-payment-server-key-local-only"


def compute_signature(order_id: str, status_code: str, gross_amount: str, server_key: str = WEBHOOK_SERVER_KEY) -> str:
    """Compute SHA-512 webhook signature (Midtrans-style scheme)."""
    raw = f"{order_id}{status_code}{gross_amount}{server_key}".encode("utf-8")
    return hashlib.sha512(raw).hexdigest()


class StrictWebhookPayload(BaseModel):
    order_id: StrictStr
    status_code: StrictStr
    gross_amount: StrictStr
    signature_key: StrictStr


app = FastAPI(title="Lab 03 — Webhook Type Confusion & HMAC")


@app.post("/vuln/webhooks/payment")
async def vuln_payment_webhook(request: Request) -> dict[str, str]:
    """VULNERABLE: assumes JSON fields are strings; non-string signature_key triggers HTTP 500."""
    try:
        body = await request.json()
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid_json") from exc

    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid_payload")

    sig = body.get("signature_key")
    if not sig:
        raise HTTPException(status_code=401, detail="invalid_signature")

    # Bug: `sig` could be a JSON list/dict/int/bool -> .lower() raises AttributeError -> HTTP 500
    expected = compute_signature(
        str(body.get("order_id", "")),
        str(body.get("status_code", "")),
        str(body.get("gross_amount", "")),
    )
    if sig.lower() != expected:
        raise HTTPException(status_code=401, detail="invalid_signature")

    return {"status": "accepted", "order_id": str(body["order_id"])}


@app.post("/fixed/webhooks/payment")
async def fixed_payment_webhook(request: Request) -> dict[str, str]:
    """FIXED: enforces StrictStr schema validation before constant-time digest verification."""
    try:
        raw_body = await request.json()
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid_json") from exc

    if not isinstance(raw_body, dict):
        raise HTTPException(status_code=400, detail="invalid_payload")

    try:
        payload = StrictWebhookPayload.model_validate(raw_body)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail="invalid_field_types") from exc

    expected = compute_signature(payload.order_id, payload.status_code, payload.gross_amount)
    provided = payload.signature_key.strip().lower()
    if not hmac.compare_digest(provided.encode("ascii", "ignore"), expected.encode("ascii")):
        raise HTTPException(status_code=401, detail="invalid_signature")

    return {"status": "accepted", "order_id": payload.order_id}
