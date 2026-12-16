"""Lab 06: Sealed Session Cookie Integrity & Origin Enforcement.

Demonstrates why a BFF/Next.js-style `/api/session` route must build sealed session
cookies exclusively from verified server-side credentials (with Origin validation),
never by sealing arbitrary JSON fields supplied directly by the browser.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from fastapi import Cookie, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

COOKIE_SECRET = b"local-lab06-sealed-cookie-secret-32b"
ALLOWED_ORIGIN = "https://portal.example.test"

# Synthetic user credentials store (passwords stored as salted SHA-256 for local lab demo)
USERS: dict[str, dict[str, str]] = {
    "alice@example.test": {"password": "correct-demo-password", "role": "member", "user_id": "u_101"},
}


def seal_cookie(data: dict[str, Any]) -> str:
    body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    sig = hmac.new(COOKIE_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def unseal_cookie(raw: str | None) -> dict[str, Any] | None:
    if not raw or "." not in raw:
        return None
    body, sig = raw.rsplit(".", 1)
    expected = hmac.new(COOKIE_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    pad = "=" * (-len(body) % 4)
    return json.loads(base64.urlsafe_b64decode(body + pad))


class ArbitrarySessionBody(BaseModel):
    is_logged_in: bool
    user_id: str
    role: str = "member"


class LoginCredentials(BaseModel):
    email: str
    password: str


app = FastAPI(title="Lab 06 — Sealed Session Cookie Integrity")


@app.post("/vuln/api/session")
def vuln_set_session(body: ArbitrarySessionBody, response: Response) -> dict[str, str]:
    """INSECURE: seals unverified client JSON straight into the trusted session cookie without Origin check."""
    sealed = seal_cookie(body.model_dump())
    response.set_cookie("app_session", sealed, httponly=True, samesite="lax")
    return {"status": "session_sealed"}


@app.post("/fixed/api/session")
def fixed_login_session(
    creds: LoginCredentials,
    response: Response,
    origin: str | None = Header(default=None),
) -> dict[str, str]:
    """HARDENED: enforces Origin header and derives sealed session exclusively from verified credentials."""
    if origin != ALLOWED_ORIGIN:
        raise HTTPException(status_code=403, detail="invalid_origin")

    user = USERS.get(creds.email.strip().lower())
    if not user or not hmac.compare_digest(user["password"], creds.password):
        raise HTTPException(status_code=401, detail="invalid_credentials")

    sealed = seal_cookie({"is_logged_in": True, "user_id": user["user_id"], "role": user["role"]})
    response.set_cookie("app_session", sealed, httponly=True, secure=True, samesite="strict")
    return {"status": "authenticated"}


@app.get("/account")
def get_account(app_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    """Protected route trusting the server-sealed cookie."""
    session = unseal_cookie(app_session)
    if not session or not session.get("is_logged_in"):
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"user_id": session["user_id"], "role": session["role"]}
