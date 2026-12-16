"""Lab 08: Credentialed CORS Reflection vs. Exact Origin Allowlist.

Demonstrates why echoing arbitrary `Origin` headers (including `null` or lookalike
subdomains such as `https://app.example.test.untrusted.invalid`) together with
`Access-Control-Allow-Credentials: true` exposes authenticated responses cross-origin,
vs. validating against an explicit exact-match allowlist with `Vary: Origin`.
"""

from __future__ import annotations

from fastapi import FastAPI, Header, Response

TRUSTED_ORIGINS = frozenset({
    "https://app.example.test",
    "https://portal.example.test",
})

app = FastAPI(title="Lab 08 — CORS Origin Allowlist Hardening")


@app.get("/vuln/profile")
def vuln_profile(response: Response, origin: str | None = Header(default=None)) -> dict[str, str]:
    """INSECURE: reflects any Origin (including `null`) with Allow-Credentials: true."""
    if origin is not None:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return {"user": "alice", "email": "alice@example.test"}


@app.get("/fixed/profile")
def fixed_profile(response: Response, origin: str | None = Header(default=None)) -> dict[str, str]:
    """HARDENED: emits CORS headers only for exact matches in TRUSTED_ORIGINS + Vary: Origin."""
    response.headers["Vary"] = "Origin"
    if origin in TRUSTED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return {"user": "alice", "email": "alice@example.test"}
