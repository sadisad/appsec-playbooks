# Vulnerable-vs-Fixed Security Micro-Labs

Four self-contained, local-only FastAPI micro-labs with automated `pytest` verification. Each lab implements a **vulnerable (`/vuln/...`)** route alongside its **hardened (`/fixed/...`)** counterpart so engineers can reproduce the exact failure mode and verify the mitigation offline.

| Lab | Vulnerability Class | Key Takeaway |
|---|---|---|
| [`01-bola-jwt-claim-binding`](01-bola-jwt-claim-binding/) | OWASP API1: BOLA / IDOR & JWT `alg:none` | Always derive the acting identity from the verified token `sub` claim—never from client query/body parameters. |
| [`02-otp-rate-limit-race-condition`](02-otp-rate-limit-race-condition/) | CWE-362: TOCTOU Race Condition | Guard OTP send cooldowns atomically *before* external I/O (e.g., Redis `SET NX EX` or row lock). |
| [`03-webhook-type-confusion-and-hmac`](03-webhook-type-confusion-and-hmac/) | CWE-20 / CWE-208: JSON Type Confusion & Webhook Auth | Enforce strict schema types (`StrictStr`) before comparing webhook signatures with `hmac.compare_digest`. |
| [`04-websocket-entitlement-drift`](04-websocket-entitlement-drift/) | CWE-863: Cross-Protocol Authorization Drift | Share entitlement/projection policy across HTTP and WebSocket consumers—auth + Origin checks alone do not enforce tiers. |

## Running the Labs

```bash
pip install -r labs/requirements.txt
pytest labs -v
```
