# Vulnerability Report / Responsible Disclosure Template

> Use this template when submitting findings to an authorized Bug Bounty / VDP program or internal CSIRT. Every claim should be grounded in verifiable, non-destructive evidence and clearly distinguish **proven behavior** from **inferred impact**.

---

## Metadata

| Field | Value |
|---|---|
| **Title** | `<Vulnerability Class> in <Component/Endpoint> Allows <Concrete Impact>` |
| **Target / Asset** | `<In-scope hostname / app package & version>` |
| **Vulnerability Class** | `<e.g., OWASP API1:2023 BOLA / CWE-639>` |
| **Suggested Severity** | `<Critical / High / Medium / Low>` (`CVSS:3.1/...`) |
| **Date Discovered** | `YYYY-MM-DD` |
| **Testing Mode** | `<e.g., Non-destructive, self-owned test accounts only, <=1 req/s>` |

---

## 1. Executive Summary

2–4 concise sentences explaining:
- **What** the flaw is and **where** it lives.
- **Who** can trigger it (unauthenticated vs. authenticated low-privilege user).
- **What** concrete impact was proven (without exaggerating unproven chains).

---

## 2. Affected Scope & Preconditions

- **Endpoint / Component:** `METHOD https://example.com/api/v1/...` (or mobile package `com.example.app` vX.Y.Z, SHA-256 `...`)
- **Preconditions:** `<None / Self-registered account / Specific role>`
- **Out-of-scope / untouched:** `<Explicitly note what was NOT touched (real user data, payments, third-party vendors)>`

---

## 3. Technical Root Cause

Explain *why* the application behaves unsafely (e.g., authorization checks read an unverified client parameter instead of the signed JWT `sub` claim; non-atomic check-then-act around OTP cooldown; missing entitlement filter on a WebSocket consumer).

---

## 4. Minimal Steps to Reproduce

> Keep reproduction minimal, repeatable, and safe. Use synthetic/self-owned test identities only. Mask any accidentally returned sensitive fields.

1. **Baseline / Negative Control (Expected Defense):**
   ```bash
   # Demonstrate what the server properly blocks or how normal authorized access behaves
   ```
2. **Trigger the Vulnerability:**
   ```bash
   # Minimal curl / script using self-owned test account or synthetic sentinel value
   ```
3. **Observed Result:**
   ```json
   {
     "status": "example redacted response proving the defect"
   }
   ```
4. **Expected Result:**
   `<e.g., HTTP 403 Forbidden or HTTP 400 Bad Request>`

---

## 5. Impact & Explicit Boundaries

- **Proven impact:** `<List only what was directly verified>`
- **Potential / inferred impact (not executed):** `<Clearly label anything intentionally NOT executed to stay safe, e.g., accessing real customer accounts or completing real financial transactions>`
- **Mitigating controls observed:** `<e.g., private IP ranges blocked on SSRF fetcher; rate limiting applied at CDN edge>`

---

## 6. Recommended Remediation

Provide concrete, prioritized fixes:
1. **Immediate fix (root cause):** `<Code/config change that eliminates the flaw>`
2. **Defense-in-depth:** `<Secondary guardrail, e.g., CSP, schema validation, monitoring/alerting>`
3. **Regression test:** `<Automated test case to prevent reintroduction>`

---

## 7. Disclosure & Handling Notes

- **Data handling:** Confirm whether any real user data was viewed; if an unauthenticated endpoint returned real records during a single verification request, confirm that raw payloads were deleted and only masked fields appear in this report.
- **Disclosure preference:** Coordinated disclosure after remediation and vendor confirmation.
