"""Lab 02: OTP Rate-Limit Race Condition (TOCTOU) vs. Atomic Reservation.

Demonstrates how a naive check-then-act cooldown around asynchronous I/O allows
concurrent requests to bypass a nominal 1-OTP-per-30s rate limit and multiply
attacker guess budgets / outbound SMS-email volume.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

COOLDOWN_SECONDS = 30.0


@dataclass
class OtpStore:
    last_sent_at: dict[str, float] = field(default_factory=dict)
    issued_count: dict[str, int] = field(default_factory=dict)
    locks: dict[str, asyncio.Lock] = field(default_factory=dict)

    def reset(self) -> None:
        self.last_sent_at.clear()
        self.issued_count.clear()
        self.locks.clear()

    def lock_for(self, identifier: str) -> asyncio.Lock:
        lock = self.locks.get(identifier)
        if lock is None:
            lock = asyncio.Lock()
            self.locks[identifier] = lock
        return lock


class OtpRequest(BaseModel):
    identifier: str


vuln_store = OtpStore()
fixed_store = OtpStore()
app = FastAPI(title="Lab 02 — OTP Cooldown Race Condition")


async def _simulate_provider_dispatch() -> str:
    """Simulate external SMS/Email/DB latency (~40 ms)."""
    await asyncio.sleep(0.04)
    return f"{secrets.randbelow(1_000_000):06d}"


@app.post("/vuln/otp/send")
async def vuln_send_otp(req: OtpRequest) -> dict[str, object]:
    """VULNERABLE: non-atomic check-then-act before awaiting external I/O."""
    now = time.monotonic()
    last = vuln_store.last_sent_at.get(req.identifier)
    if last is not None and (now - last) < COOLDOWN_SECONDS:
        raise HTTPException(status_code=429, detail="cooldown_active")

    # Race window: multiple concurrent coroutines pass the check above before timestamp is written
    await _simulate_provider_dispatch()

    vuln_store.last_sent_at[req.identifier] = time.monotonic()
    vuln_store.issued_count[req.identifier] = vuln_store.issued_count.get(req.identifier, 0) + 1
    return {"status": "sent", "issued_total": vuln_store.issued_count[req.identifier]}


@app.post("/fixed/otp/send")
async def fixed_send_otp(req: OtpRequest) -> dict[str, object]:
    """FIXED: atomically checks & reserves the cooldown slot BEFORE external I/O.

    In distributed production systems, use Redis `SET otp:cooldown:<id> 1 NX EX 30`
    or a PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` / row-level lock.
    """
    lock = fixed_store.lock_for(req.identifier)
    async with lock:
        now = time.monotonic()
        last = fixed_store.last_sent_at.get(req.identifier)
        if last is not None and (now - last) < COOLDOWN_SECONDS:
            raise HTTPException(status_code=429, detail="cooldown_active")
        # Reserve the window BEFORE releasing the lock and performing I/O
        fixed_store.last_sent_at[req.identifier] = now
        fixed_store.issued_count[req.identifier] = fixed_store.issued_count.get(req.identifier, 0) + 1
        seq = fixed_store.issued_count[req.identifier]

    await _simulate_provider_dispatch()
    return {"status": "sent", "issued_total": seq}
