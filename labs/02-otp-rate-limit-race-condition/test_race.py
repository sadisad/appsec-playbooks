"""Concurrent tests proving TOCTOU bypass on /vuln/otp/send and strict atomic enforcement on /fixed/otp/send."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

import httpx


def _load_lab_module():
    path = Path(__file__).with_name("otp_race_app.py")
    spec = importlib.util.spec_from_file_location("lab02_otp_race_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()


async def _burst(endpoint: str, count: int = 10) -> list[int]:
    transport = httpx.ASGITransport(app=lab.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        tasks = [client.post(endpoint, json={"identifier": "user@example.test"}) for _ in range(count)]
        responses = await asyncio.gather(*tasks)
        return [r.status_code for r in responses]


def test_vuln_otp_cooldown_bypassed_by_concurrency() -> None:
    lab.vuln_store.reset()
    statuses = asyncio.run(_burst("/vuln/otp/send", count=10))
    accepted = statuses.count(200)
    # Multiple concurrent requests slip past the non-atomic check-then-act guard
    assert accepted > 1
    assert lab.vuln_store.issued_count["user@example.test"] == accepted


def test_fixed_otp_cooldown_enforces_single_issue_under_concurrency() -> None:
    lab.fixed_store.reset()
    statuses = asyncio.run(_burst("/fixed/otp/send", count=10))
    assert statuses.count(200) == 1
    assert statuses.count(429) == 9
    assert lab.fixed_store.issued_count["user@example.test"] == 1
