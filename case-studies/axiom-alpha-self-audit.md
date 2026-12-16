# Case Study: Security Self-Audit & Hardening of Axiom Alpha

> **Engagement type:** First-party security self-assessment (owner-authorized)  
> **Target system:** Axiom Alpha (`axiom-alpha.com`) — Equity-analysis web platform  
> **Stack:** Django, Django Channels (WebSockets), Midtrans payment webhooks, Cloudflare edge  
> **Approach:** Hybrid AI-assisted reconnaissance + manual verification of authentication, authorization, payment webhook integrity, and business logic

---

## 1. Objective & Scope

Before expanding paid features on **Axiom Alpha**, I conducted a structured application security self-audit against my own platform using an automated multi-agent assessment workflow paired with manual verification.

The goal was twofold:
1. Validate whether existing server-side controls (authentication, CSRF, IDOR/BOLA isolation, payment signature verification, and tier paywalls) held under adversarial input.
2. Identify subtle cross-layer or edge-case defects that routine functional tests typically miss.

**Testing boundaries:**
- Only self-registered test accounts were used.
- No real payment settlements were executed.
- All findings were verified with explicit negative controls to separate true gaps from properly enforced boundaries.

---

## 2. Controls Verified (What Held Up)

Documenting **negative results** is as important as logging bugs—it confirms where defense-in-depth is already working and avoids wasting remediation effort:

| Control Area | Verification Performed | Outcome |
|---|---|---|
| **Cross-User Isolation (BOLA / IDOR)** | Tested object lookups and portfolio routes across distinct accounts | **Passed** — strict ownership scoping enforced server-side. |
| **CSRF & CORS** | Probed state-changing routes without valid CSRF tokens and tested cross-origin reflection | **Passed** — Django CSRF enforced; no wildcard/reflected credentialed CORS. |
| **Injection Surfaces** | Fuzzed search/watchlist/API inputs for SQLi, XSS, NoSQLi, and open redirects | **Passed** — parameterized queries and output escaping prevented injection. |
| **Email Uniqueness / Mixed-Case Takeover** | Attempted mixed-case duplicate registration and password-reset differential probes | **Passed** — case-insensitive email uniqueness enforced; generic reset responses. |
| **HTTP Tier Paywall** | Accessed premium HTTP views and JSON APIs using a Basic/free account | **Passed** — consistently blocked with `402` (`premium_required`) / `302` upgrade redirect / locked payload slices. |
| **WebSocket Upgrade Hygiene** | Tested WebSocket upgrades with (a) no session cookie, (b) missing `Origin`, (c) foreign `Origin`, and (d) `Origin: null` | **Passed** — all four rejected at handshake with `403 Forbidden`. |
| **Webhook Signature Cryptography** | Sent missing, empty, and forged Midtrans `signature_key` values | **Passed** — rejected with `401 invalid_signature`. |
| **Production Error Hygiene** | Triggered exception paths to inspect response headers and bodies | **Passed** — `DEBUG=False`; generic static error page with zero traceback/path leakage. |
| **Client Bundle Secret Hygiene** | Inspected served JavaScript assets for embedded keys or internal endpoints | **Passed** — no secrets exposed in frontend assets. |

---

## 3. Findings & Root-Cause Analysis

The audit uncovered **three genuine issues**—one Medium architectural authorization gap and two Low input-validation/robustness defects.

### Finding 1 (Medium): Cross-Protocol Entitlement Drift (HTTP vs. WebSocket)

- **Class:** Broken Access Control / Subscription Entitlement Bypass (CWE-863)
- **What happened:**
  - The HTTP API enforced tier entitlements per view (`402` / redirect / locked slices for Basic accounts).
  - The real-time WebSocket consumer enforced **authentication** (`sessionid`) and **same-origin protection** (`Origin` check), rejecting anonymous and cross-site handshakes with `403`.
  - However, once an authenticated Basic user passed the WebSocket handshake, the consumer broadcast full market snapshots—including premium order-book depth and foreign-flow fields—without evaluating the user's subscription tier.
- **Root cause:** Authorization policy lived inside HTTP view decorators instead of a shared domain/service layer consumed by both HTTP views and WebSocket consumers.
- **Remediation pattern:**
  1. Extract entitlement checks and field projection into a **single shared policy helper** (e.g., `filter_market_snapshot_for_user(user, snapshot)`).
  2. Enforce tier filtering both on initial snapshot push (`connect()`) and on subsequent channel group broadcasts (or split broadcasts into separate channel groups such as `prices_basic` vs. `prices_premium`).
  3. Add automated integration tests verifying that a Basic account receives identical field restrictions over HTTP **and** WebSockets.
  - See runnable demonstration in [`labs/04-websocket-entitlement-drift/`](../labs/04-websocket-entitlement-drift/).

### Finding 2 (Low): Unhandled Non-String JSON Type Confusion on Payment Webhook

- **Class:** Improper Input Validation / Unhandled Exception (CWE-20)
- **What happened:**
  - The Midtrans webhook handler safely rejected malformed JSON (`400`) and invalid string signatures (`401`).
  - However, supplying a **non-string JSON type** for `signature_key` (e.g., a JSON array `["x"]` instead of a string) bypassed presence checks and crashed a downstream string/bytes comparison with an unhandled exception (`HTTP 500`).
- **Impact boundary:** No authentication or payment-integrity bypass occurred, and `DEBUG=False` prevented stack-trace disclosure. The defect was strictly a robustness/error-noise flaw on an unauthenticated public callback.
- **Remediation pattern:**
  1. Validate the parsed JSON body against an explicit schema (e.g., Pydantic `StrictStr` or explicit `isinstance(val, str)` checks) **before** performing any cryptographic comparison.
  2. Always compare digests with `hmac.compare_digest` on encoded UTF-8 strings of verified type, returning `400 Bad Request` on schema mismatches and `401 Unauthorized` on signature mismatches.
  - See runnable demonstration in [`labs/03-webhook-type-confusion-and-hmac/`](../labs/03-webhook-type-confusion-and-hmac/).

### Finding 3 (Low): Unhandled Input Edge Case on Watchlist Toggle

- **Class:** Improper Input Validation (CWE-20)
- **What happened:**
  - Sending angle-bracket characters (`<` or `>`) in the `symbol` parameter produced an unhandled `HTTP 500` instead of a structured `400` validation error (verified non-XSS: no reflection occurred, and quota limits remained enforced).
- **Remediation pattern:**
  - Enforce a strict allowlist regex for ticker symbols (e.g., `^[A-Z0-9.:_-]{1,20}$`) at the request boundary and return `400` with a consistent JSON error envelope for rejected symbols.

---

## 4. Key Takeaways for Builders

1. **Mirror policies across protocols:** Whenever an app adds WebSockets, GraphQL subscriptions, or Server-Sent Events alongside REST/HTTP views, security decorators on HTTP views do not automatically protect real-time channels. Centralize authorization in the service layer or separate pub/sub groups by entitlement tier.
2. **Never trust JSON field types:** `json.loads()` accepts arrays, objects, booleans, numbers, and `null` for any key. Any handler doing string operations or HMAC comparisons on unvalidated JSON fields is one non-string payload away from `500` errors (and in looser languages, subtle truthiness/bypass bugs).
3. **Self-audits catch blind spots early:** Running adversarial tests against your own production stack—even when standard framework protections (CSRF, ORM, `DEBUG=False`) are already enabled—surfaces architectural assumptions that unit tests rarely question.
