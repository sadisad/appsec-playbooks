"""Regression tests for Lab 08: credentialed CORS reflection vs. exact allowlist."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("cors_app.py")
    spec = importlib.util.spec_from_file_location("lab08_cors_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


@pytest.mark.parametrize(
    "untrusted_origin",
    [
        "https://untrusted.example",
        "null",
        "https://app.example.test.untrusted.example",
        "http://app.example.test",
    ],
)
def test_insecure_cors_reflects_untrusted_origins_with_credentials(untrusted_origin: str) -> None:
    resp = client.get("/vuln/profile", headers={"Origin": untrusted_origin})
    assert resp.headers.get("access-control-allow-origin") == untrusted_origin
    assert resp.headers.get("access-control-allow-credentials") == "true"


@pytest.mark.parametrize(
    "untrusted_origin",
    [
        "https://untrusted.example",
        "null",
        "https://app.example.test.untrusted.example",
        "http://app.example.test",
    ],
)
def test_hardened_cors_omits_headers_for_untrusted_origins(untrusted_origin: str) -> None:
    resp = client.get("/fixed/profile", headers={"Origin": untrusted_origin})
    assert "access-control-allow-origin" not in resp.headers
    assert "access-control-allow-credentials" not in resp.headers
    assert resp.headers.get("vary") == "Origin"


def test_hardened_cors_allows_exact_trusted_origin() -> None:
    origin = "https://app.example.test"
    resp = client.get("/fixed/profile", headers={"Origin": origin})
    assert resp.headers.get("access-control-allow-origin") == origin
    assert resp.headers.get("access-control-allow-credentials") == "true"
    assert resp.headers.get("vary") == "Origin"
