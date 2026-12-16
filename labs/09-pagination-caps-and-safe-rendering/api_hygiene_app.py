"""Lab 09: Bounded Pagination (CWE-770), Safe Inline Rendering, and Structured Error Hygiene.

Covers three recurring API hygiene issues:
  1. Unbounded collection endpoints (`getAll` dumping an entire catalog regardless of limit params)
     vs. strict pagination caps (`1 <= limit <= 50`).
  2. Interpolating raw user input into an inline HTML `<script>` block vs. JSON-safe data
     attributes + HTML escaping and a restrictive Content-Security-Policy header.
  3. Reflecting raw database/driver error strings on malformed NUL-byte input vs. strict
     input sanitization and generic error envelopes.
"""

from __future__ import annotations

import html
import json

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

CATALOG_ITEMS = [{"id": i, "sku": f"SKU-{i:04d}", "name": f"Item {i}"} for i in range(1, 501)]
MAX_PAGE_SIZE = 50

app = FastAPI(title="Lab 09 — Pagination Caps, Safe Rendering & Error Hygiene")


@app.get("/vuln/catalog/all")
def vuln_unbounded_catalog(limit: int | None = Query(default=None)) -> dict[str, object]:
    """INSECURE: ignores limit/pagination parameters and dumps all 500 records every call."""
    _ = limit
    return {"total": len(CATALOG_ITEMS), "items": CATALOG_ITEMS}


@app.get("/fixed/catalog")
def fixed_paginated_catalog(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=20, ge=1, le=MAX_PAGE_SIZE),
) -> dict[str, object]:
    """HARDENED: enforces strict offset/limit bounds (<= 50 items per request)."""
    page = CATALOG_ITEMS[offset : offset + limit]
    return {"total": len(CATALOG_ITEMS), "offset": offset, "limit": limit, "items": page}


@app.get("/vuln/receipt", response_class=HTMLResponse)
def vuln_receipt_page(phone: str = Query(default="")) -> HTMLResponse:
    """INSECURE: interpolates raw query input directly inside an inline <script> string."""
    body = f"<html><body><script>const userPhone = '{phone}';</script></body></html>"
    return HTMLResponse(content=body)


@app.get("/fixed/receipt", response_class=HTMLResponse)
def fixed_receipt_page(phone: str = Query(default="")) -> HTMLResponse:
    """HARDENED: escapes output for HTML context, avoids inline script interpolation, and sets strict CSP."""
    safe_json_attr = html.escape(json.dumps({"phone": phone}), quote=True)
    body = f'<html><body><div id="receipt" data-context="{safe_json_attr}"></div></body></html>'
    return HTMLResponse(
        content=body,
        headers={
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/fixed/lookup")
def fixed_safe_lookup(identifier: str = Query(..., min_length=1, max_length=64)) -> dict[str, str]:
    """HARDENED: rejects NUL bytes cleanly with 400 instead of passing raw input to DB drivers."""
    if "\x00" in identifier:
        raise HTTPException(status_code=400, detail="invalid_identifier_characters")
    return {"status": "checked", "identifier": identifier}
