# Playbook 01: Web & API Authorization, Session, and Business-Logic Audits

A field-tested checklist for auditing modern REST, GraphQL, and WebSocket backends (OWASP API Security Top 10 & ASVS). Each pattern pairs **how to test safely** (non-destructive, using self-owned accounts/sentinels) with **how to fix at the architectural level**.

---

## 1. Authentication & OTP State-Machine Flaws

OTP/SMS/WhatsApp login flows frequently break when identity generation, rate limiting, and token issuance are split across microservices or client code.

### What to Check
- **Pre-OTP session issuance:** Does an initialization or pre-auth endpoint mint a full session JWT before an out-of-band OTP challenge is verified server-side?
- **Client-generated secrets:** Does the mobile/web client generate the OTP or challenge nonce locally and send it to `init`, making `verify` merely echo back the client's own value?
- **Identifier rebinding:** After OTP verification succeeds for phone/email `A`, can the caller supply a different `phone`/`user_id` `B` in the `verify` or `token` step?
- **OTP throttle TOCTOU race condition:** If cooldown enforcement does `SELECT last_sent_at` followed by `INSERT/SEND` without an atomic lock or transaction, sending 10–15 concurrent requests can trigger multiple valid OTPs and reset per-code attempt counters.
- **Account-lockout DoS & silent mail/SMS flooding:** If wrong OTP attempts lock the target *account* instead of throttling the *caller*, an unauthenticated attacker can permanently deny login/password recovery for known accounts.
- **Enumeration oracles:** Compare error envelopes across `/auth/methods`, `/login`, `/otp/send`, and `/password/reset` for registered vs. non-existent synthetic identifiers.

### Defensive Remediation
- Generate OTPs exclusively on the server using a CSPRNG (`secrets.randbelow`), store only a salted hash with short TTL (≤ 5 min) and strict max attempts (3–5), and bind the challenge record to the normalized identifier (`phone`/`email`). See [`labs/05-server-otp-and-signed-tokens/`](../labs/05-server-otp-and-signed-tokens/).
- Never issue account-scoped tokens before verification completes. If a pre-auth token is needed, scope it explicitly (`aud: "pre_auth"`, 2-minute TTL) so business endpoints reject it.
- Enforce OTP send cooldowns atomically (e.g., Redis `SET key 1 NX EX 60` or Postgres `INSERT ... ON CONFLICT` / `SELECT ... FOR UPDATE`). See [`labs/02-otp-rate-limit-race-condition/`](../labs/02-otp-rate-limit-race-condition/).

---

## 2. Broken Object Level Authorization (BOLA / IDOR)

### What to Check
- **Client-supplied identity override:** Endpoints that require a valid JWT `Authorization: Bearer ...` header, **yet** read `?customer_id=`, `?user_id=`, or body `account_id` from the request instead of deriving the principal from the verified token's `sub` claim.
- **Sequential surrogate keys without owner predicates:** `GET /orders/{id}`, `GET /payments/{order_id}`, `GET /carts/{id}` returning another user's object when authenticated as User A (or with only a shared app-level API key / Basic auth header).
- **Cross-protocol authorization drift:** REST/HTTP routes enforce ownership or subscription tiers (`402`/`403`), while WebSocket channels, GraphQL subscriptions, or export endpoints only check "is logged in". See [`labs/04-websocket-entitlement-drift/`](../labs/04-websocket-entitlement-drift/).

### Defensive Remediation
- Derive the acting user ID **exclusively** from the verified session or JWT `sub` claim—never accept `customer_id`/`user_id` from query strings or request bodies for self-service routes.
- Push ownership predicates into the data-access layer (`WHERE id = $1 AND owner_id = $2`), not ad-hoc controller checks.
- See [`labs/01-bola-jwt-claim-binding/`](../labs/01-bola-jwt-claim-binding/).

---

## 3. Session & Token Hardening (JWT, Sealed Cookies, CORS)

### What to Check
- **Client-controlled session sealing:** Endpoints such as `POST /api/session` that serialize arbitrary client-supplied JSON straight into a sealed cookie (e.g., `iron-session`) without verifying an upstream identity assertion or CSRF/Origin header.
- **JWT validation gaps:** Test `alg: none`, HS256/RS256 key confusion, missing `iss`/`aud`/`exp` validation, and whether expired or logged-out refresh tokens rotate/revoke cleanly.
- **Unsigned / static-salt tokens:** Decode Base64/hex tokens to verify they are cryptographically signed (HMAC/EdDSA/opaque random server token), not `base64(uuid + timestamp + static_salt)`.
- **Credentialed CORS reflection:** Send `Origin: https://evil.example`, `Origin: null`, and `Origin: https://target.com.evil.example`. Flag any response combining `Access-Control-Allow-Credentials: true` with a reflected untrusted `Access-Control-Allow-Origin`.

### Defensive Remediation
- Construct sealed sessions exclusively from server-verified authentication results; bind `SameSite=Lax|Strict`, `HttpOnly`, `Secure`, and verify `Origin`/`Referer` on session-mutating routes. See [`labs/06-session-cookie-integrity/`](../labs/06-session-cookie-integrity/).
- Use an explicit, exact-match CORS origin allowlist (never regex suffix matches without anchoring, never reflect `null` with credentials). See [`labs/08-cors-allowlist-hardening/`](../labs/08-cors-allowlist-hardening/).

---

## 4. GraphQL & Frontend Bundle Recon (When Introspection Is Disabled)

Disabling GraphQL introspection is good hygiene, **not** an access control.

### What to Check
- **Operation recovery from JS bundles:** Compiled SPA bundles (`main.*.js`, lazy chunks) routinely embed full GraphQL query/mutation strings, fragment names, and internal admin routes. Use [`tools/js_graphql_extractor.py`](../tools/js_graphql_extractor.py) on authorized local build artifacts.
- **Production source maps:** Check whether `.js.map` files are publicly served in production (`//# sourceMappingURL=...`), exposing full TypeScript/React source code, internal route inventories, and fallback secrets.
- **Server-side fetchers (SSRF):** Audit link-preview, metadata, webhook-test, and PDF/image-proxy queries (`getLinkPreview(url)`, `/proxy`, `/webhook/test`) using a controlled out-of-band canary, and verify whether both initial DNS resolution and HTTP redirects block RFC1918, loopback, IPv6-mapped, and cloud metadata (`169.254.169.254`) ranges.

### Defensive Remediation
- Disable production source maps (`productionBrowserSourceMaps: false` in Next.js, `GENERATE_SOURCEMAP=false` in CRA, `sourcemap: false` in Vite) and purge CDN caches.
- For server-side URL fetchers, enforce a strict egress proxy or DNS-pinning resolver that validates the resolved IP against deny-lists *after* DNS resolution and on *every* redirect hop. See [`labs/07-ssrf-url-validator/`](../labs/07-ssrf-url-validator/).

---

## 5. Business Logic, Pricing & Payment Webhook Integrity

### What to Check
- **Client-computed totals & discounts:** Verify that checkout/quote APIs recompute line-item prices, discounts, taxes, and fees strictly from server-side catalog records—never trusting `price`, `subtotal`, `discountAmount`, or `totalAmount` from the client.
- **Quantity, negative value, and voucher edge cases:** Test negative/zero/fractional quantities, duplicate voucher stacking, and whether voucher quotas are decremented on *unpaid* client paths (griefing/inventory burn).
- **Webhook signature & schema validation:** Verify cryptographic signature enforcement (HMAC-SHA256/SHA512 using `compare_digest`), replay/idempotency handling, and **JSON type safety** (sending non-string JSON types for signature or amount fields should yield `400`, never `500`). See [`labs/03-webhook-type-confusion-and-hmac/`](../labs/03-webhook-type-confusion-and-hmac/).
- **Unbounded collection endpoints & verbose errors:** Check for `getAll` endpoints without pagination caps (CWE-770) and test malformed inputs (`%00` NUL bytes, wrong JSON types, invalid enums) to verify no raw SQL queries, stack traces, or framework internals leak. See [`labs/09-pagination-caps-and-safe-rendering/`](../labs/09-pagination-caps-and-safe-rendering/).
