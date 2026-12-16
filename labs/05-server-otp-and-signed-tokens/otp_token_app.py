"""Lab 05: Server-Generated OTP & HMAC-Signed Session Tokens.

Compares an insecure authentication flow (accepting client-provided OTP values and
issuing unsigned Base64 tokens) against a hardened server-authoritative flow using
CSPRNG OTP generation, hashed storage, identity binding, and HMAC-SHA256 tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

TOKEN_SECRET = b"local-lab05-hmac-signing-key"
STATIC_DEMO_SALT = "DEMO_STATIC_SALT"


@dataclass
class ChallengeRecord:
    phone: str
    otp_hash: str
    expires_at: float
    attempts: int = 0
    consumed: bool = False


class InsecureInitReq(BaseModel):
    session_id: str
    otp: str
    phone: str


class InsecureVerifyReq(BaseModel):
    session_id: str
    otp: str
    phone: str


class HardenedInitReq(BaseModel):
    phone: str


class HardenedVerifyReq(BaseModel):
    challenge_id: str
    otp: str
    phone: str


insecure_challenges: dict[str, str] = {}
hardened_challenges: dict[str, ChallengeRecord] = {}
app = FastAPI(title="Lab 05 — Server-Generated OTP & Signed Tokens")


def _hash_otp(challenge_id: str, otp: str) -> str:
    return hmac.new(TOKEN_SECRET, f"{challenge_id}:{otp}".encode("utf-8"), hashlib.sha256).hexdigest()


def mint_signed_token(subject: str) -> str:
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": subject, "iat": int(time.time())}, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    sig = hmac.new(TOKEN_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_signed_token(token: str) -> dict[str, object]:
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=401, detail="malformed_token")
    payload_b64, sig = parts
    expected = hmac.new(TOKEN_SECRET, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="invalid_signature")
    pad = "=" * (-len(payload_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64 + pad))


@app.post("/vuln/otp/init")
def vuln_init(req: InsecureInitReq) -> dict[str, str]:
    """INSECURE: stores an OTP chosen by the client instead of generating one server-side."""
    insecure_challenges[req.session_id] = req.otp
    return {"status": "pending", "session_id": req.session_id}


@app.post("/vuln/otp/verify")
def vuln_verify(req: InsecureVerifyReq) -> dict[str, str]:
    """INSECURE: echoes back client-chosen OTP, ignores initial phone, and returns an unsigned token."""
    expected = insecure_challenges.get(req.session_id)
    if expected is None or expected != req.otp:
        raise HTTPException(status_code=401, detail="invalid_otp")
    unsigned_raw = f"{req.phone}:{req.session_id}:{STATIC_DEMO_SALT}".encode("utf-8")
    return {"status": "verified", "phone": req.phone, "token": base64.b64encode(unsigned_raw).decode("ascii")}


@app.post("/fixed/otp/init")
def fixed_init(req: HardenedInitReq) -> dict[str, str]:
    """HARDENED: server generates CSPRNG challenge_id and 6-digit OTP bound to normalized phone."""
    challenge_id = secrets.token_urlsafe(16)
    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    hardened_challenges[challenge_id] = ChallengeRecord(
        phone=req.phone.strip(),
        otp_hash=_hash_otp(challenge_id, otp_code),
        expires_at=time.monotonic() + 300.0,
    )
    # In production, send otp_code strictly out-of-band; returned only in this local test double.
    return {"challenge_id": challenge_id, "debug_out_of_band_otp": otp_code}


@app.post("/fixed/otp/verify")
def fixed_verify(req: HardenedVerifyReq) -> dict[str, str]:
    """HARDENED: verifies server-generated OTP hash, phone binding, expiry, attempt limit, and signs token."""
    record = hardened_challenges.get(req.challenge_id)
    if record is None or record.consumed or time.monotonic() > record.expires_at:
        raise HTTPException(status_code=401, detail="invalid_or_expired_challenge")

    if record.attempts >= 5:
        record.consumed = True
        raise HTTPException(status_code=429, detail="max_attempts_exceeded")

    record.attempts += 1
    if not hmac.compare_digest(record.phone, req.phone.strip()):
        raise HTTPException(status_code=401, detail="phone_mismatch")

    candidate_hash = _hash_otp(req.challenge_id, req.otp)
    if not hmac.compare_digest(record.otp_hash, candidate_hash):
        raise HTTPException(status_code=401, detail="invalid_otp")

    record.consumed = True
    return {"status": "verified", "phone": record.phone, "token": mint_signed_token(record.phone)}
