"""Lab 07: SSRF Defense for Link-Preview / Server-Side Fetchers.

Pure offline simulation (uses an injected DNS resolver & HTTP redirect table—zero
real network calls). Demonstrates why naive string checks fail on DNS aliases,
IPv6-mapped IPv4 addresses, and HTTP redirects, vs. validating resolved IP addresses
on the initial target AND every redirect hop.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query

# Synthetic offline DNS table for deterministic testing (RFC 5737 TEST-NET-1 = 192.0.2.x)
MOCK_DNS: dict[str, list[str]] = {
    "public.example.test": ["93.184.216.34"],
    "redirect.example.test": ["93.184.216.35"],
    "rebind-internal.example.test": ["10.0.0.15"],
    "metadata-alias.example.test": ["169.254.169.254"],
    "v6mapped.example.test": ["::ffff:127.0.0.1"],
    "localhost": ["127.0.0.1"],
}

# Synthetic offline redirect map
MOCK_REDIRECTS: dict[str, str] = {
    "https://redirect.example.test/go": "http://169.254.169.254/latest/meta-data/",
}


@dataclass(frozen=True)
class PreviewResult:
    final_url: str
    resolved_ip: str
    title: str


def _is_globally_routable(ip_str: str) -> bool:
    """Return True only if IP is globally routable (blocks private, loopback, link-local, metadata, IPv6-mapped)."""
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_mock_host(hostname: str) -> list[str]:
    try:
        # Handle literal IP addresses directly
        ipaddress.ip_address(hostname.strip("[]"))
        return [hostname.strip("[]")]
    except ValueError:
        pass
    ips = MOCK_DNS.get(hostname.lower())
    if not ips:
        raise HTTPException(status_code=400, detail="unresolvable_host")
    return ips


def validate_safe_url(raw_url: str) -> tuple[str, str]:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="disallowed_scheme")
    if not parsed.hostname:
        raise HTTPException(status_code=400, detail="missing_hostname")

    resolved_ips = resolve_mock_host(parsed.hostname)
    for ip_str in resolved_ips:
        if not _is_globally_routable(ip_str):
            raise HTTPException(status_code=403, detail="blocked_non_public_ip")

    return raw_url, resolved_ips[0]


def safe_fetch_preview(url: str, max_redirects: int = 3) -> PreviewResult:
    """Re-validates scheme and resolved IP on the initial URL and every redirect hop."""
    current = url
    for _ in range(max_redirects + 1):
        validated_url, pinned_ip = validate_safe_url(current)
        next_hop = MOCK_REDIRECTS.get(validated_url)
        if next_hop is None:
            return PreviewResult(final_url=validated_url, resolved_ip=pinned_ip, title="Example Public Page")
        current = next_hop
    raise HTTPException(status_code=400, detail="too_many_redirects")


app = FastAPI(title="Lab 07 — SSRF URL & Redirect Validator")


@app.get("/vuln/link-preview")
def vuln_link_preview(url: str = Query(...)) -> dict[str, str]:
    """INSECURE: naive string check only rejects literal 'localhost'/'127.0.0.1' and ignores redirects/DNS."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname in ("localhost", "127.0.0.1"):
        raise HTTPException(status_code=403, detail="blocked_url")

    # Follows redirects and resolves DNS aliases without re-checking destination IP ranges
    target = MOCK_REDIRECTS.get(url, url)
    target_host = urlparse(target).hostname or ""
    ips = resolve_mock_host(target_host)
    return {"fetched_url": target, "resolved_ip": ips[0], "title": "Fetched Without IP Policy"}


@app.get("/fixed/link-preview")
def fixed_link_preview(url: str = Query(...)) -> dict[str, str]:
    """HARDENED: enforces scheme allowlist and globally-routable IP checks on initial host and every redirect hop."""
    res = safe_fetch_preview(url)
    return {"fetched_url": res.final_url, "resolved_ip": res.resolved_ip, "title": res.title}
