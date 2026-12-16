"""Regression tests for Lab 07: SSRF IP-range & redirect validation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def _load_lab_module():
    path = Path(__file__).with_name("ssrf_guard_app.py")
    spec = importlib.util.spec_from_file_location("lab07_ssrf_guard_app", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = _load_lab_module()
client = TestClient(lab.app)


def test_insecure_preview_bypasses_naive_string_filter() -> None:
    # DNS alias to private RFC1918 IP passes naive string check
    resp = client.get("/vuln/link-preview", params={"url": "https://rebind-internal.example.test/status"})
    assert resp.status_code == 200
    assert resp.json()["resolved_ip"] == "10.0.0.15"

    # Redirect from public host to link-local metadata IP passes naive check
    redir = client.get("/vuln/link-preview", params={"url": "https://redirect.example.test/go"})
    assert redir.status_code == 200
    assert redir.json()["resolved_ip"] == "169.254.169.254"


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "https://rebind-internal.example.test/status",
        "https://metadata-alias.example.test/latest",
        "https://v6mapped.example.test/check",
        "https://redirect.example.test/go",
    ],
)
def test_hardened_preview_blocks_private_loopback_mapped_and_redirects(blocked_url: str) -> None:
    resp = client.get("/fixed/link-preview", params={"url": blocked_url})
    assert resp.status_code == 403
    assert resp.json()["detail"] == "blocked_non_public_ip"


def test_hardened_preview_blocks_non_http_schemes_and_allows_public_host() -> None:
    bad_scheme = client.get("/fixed/link-preview", params={"url": "file:///etc/hosts"})
    assert bad_scheme.status_code == 400
    assert bad_scheme.json()["detail"] == "disallowed_scheme"

    ok = client.get("/fixed/link-preview", params={"url": "https://public.example.test/article"})
    assert ok.status_code == 200
    assert ok.json()["resolved_ip"] == "93.184.216.34"
