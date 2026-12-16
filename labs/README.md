# Vulnerable-vs-Fixed Security Micro-Labs

Nine self-contained, local-only FastAPI micro-labs with automated `pytest` verification. Each lab implements an **insecure baseline (`/vuln/...`)** route alongside its **hardened (`/fixed/...`)** counterpart so engineers can reproduce the exact failure mode and verify the mitigation offline.

| Lab | Vulnerability Class | Key Takeaway |
|---|---|---|
| [`01-bola-jwt-claim-binding`](01-bola-jwt-claim-binding/) | OWASP API1: BOLA / IDOR & JWT `alg:none` | Always derive the acting identity from the verified token `sub` claim—never from client query/body parameters. |
| [`02-otp-rate-limit-race-condition`](02-otp-rate-limit-race-condition/) | CWE-362: TOCTOU Race Condition | Guard OTP send cooldowns atomically *before* external I/O (e.g., Redis `SET NX EX` or row lock). |
| [`03-webhook-type-confusion-and-hmac`](03-webhook-type-confusion-and-hmac/) | CWE-20 / CWE-208: JSON Type Confusion & Webhook Auth | Enforce strict schema types (`StrictStr`) before comparing webhook signatures with `hmac.compare_digest`. |
| [`04-websocket-entitlement-drift`](04-websocket-entitlement-drift/) | CWE-863: Cross-Protocol Authorization Drift | Share entitlement/projection policy across HTTP and WebSocket consumers—auth + Origin checks alone do not enforce tiers. |
| [`05-server-otp-and-signed-tokens`](05-server-otp-and-signed-tokens/) | CWE-287 / CWE-345: Client-Chosen OTP & Unsigned Tokens | Generate OTPs server-side with CSPRNG, bind them to the normalized identity, consume on use, and sign session tokens with HMAC. |
| [`06-session-cookie-integrity`](06-session-cookie-integrity/) | CWE-384 / CWE-352: Arbitrary Session Sealing & CSRF | Construct sealed cookies strictly from verified credentials and enforce `Origin` validation on session endpoints. |
| [`07-ssrf-url-validator`](07-ssrf-url-validator/) | OWASP API7 / CWE-918: SSRF & Redirect Bypass | Validate resolved IP addresses (blocking private, loopback, link-local, and IPv6-mapped ranges) on both the initial URL and every redirect hop. |
| [`08-cors-allowlist-hardening`](08-cors-allowlist-hardening/) | CWE-942: Credentialed CORS Reflection | Never reflect arbitrary or `null` origins with `Access-Control-Allow-Credentials: true`; enforce an exact allowlist + `Vary: Origin`. |
| [`09-pagination-caps-and-safe-rendering`](09-pagination-caps-and-safe-rendering/) | CWE-770 / CWE-79 / CWE-20: API Hygiene | Enforce strict pagination bounds, avoid interpolating input into inline `<script>` blocks (use escaped data attributes + CSP), and reject NUL bytes cleanly. |

## Running the Labs

```bash
pip install -r labs/requirements.txt
pytest labs -v
```
