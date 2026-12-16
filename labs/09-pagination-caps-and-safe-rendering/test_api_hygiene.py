"""Regression tests for Lab 09: bounded pagination, safe HTML rendering, and NUL-byte input handling."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("api_hygiene_app.py")
    spec = importlib.util.spec_from_file_location("lab09_api_hygiene_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


def test_vuln_catalog_ignores_limit_and_dumps_entire_collection() -> None:
    resp = client.get("/vuln/catalog/all", params={"limit": 5})
    assert resp.status_code == 200
    assert len(resp.json()["items"]) == 500


def test_fixed_catalog_enforces_pagination_caps() -> None:
    ok = client.get("/fixed/catalog", params={"offset": 10, "limit": 25})
    assert ok.status_code == 200
    assert len(ok.json()["items"]) == 25
    assert ok.json()["items"][0]["id"] == 11

    too_large = client.get("/fixed/catalog", params={"limit": 500})
    assert too_large.status_code == 422


def test_fixed_receipt_escapes_script_breakout_and_sets_csp() -> None:
    probe = "';</script><b>probe</b>"

    vuln = client.get("/vuln/receipt", params={"phone": probe})
    assert "</script><b>probe</b>" in vuln.text

    fixed = client.get("/fixed/receipt", params={"phone": probe})
    assert fixed.status_code == 200
    assert "<script>" not in fixed.text
    assert "</script><b>probe</b>" not in fixed.text
    assert "script-src 'self'" in fixed.headers["content-security-policy"]
    assert fixed.headers["x-content-type-options"] == "nosniff"


def test_fixed_lookup_rejects_nul_byte_with_400() -> None:
    resp = client.get("/fixed/lookup?identifier=alice%00")
    assert resp.status_code == 400
    assert resp.json()["detail"] == "invalid_identifier_characters"
