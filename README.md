# AppSec Playbooks & Defensive Engineering Labs

Practical application security playbooks, a first-party production self-audit case study, defensive static-analysis utilities, and runnable **vulnerable-vs-fixed** micro-labs covering Web/API authorization, mobile (Android/Flutter) attack surfaces, BaaS hardening, and AI-assisted security testing workflows.

Author: **Irsyad Zulfikar** — AI/ML Engineer & Independent AppSec Researcher ([zulfikarirsyad.my.id](https://zulfikarirsyad.my.id))

---

## Repository Map

| Directory | Contents | Purpose |
|---|---|---|
| [`case-studies/`](case-studies/) | [Axiom Alpha Security Self-Audit](case-studies/axiom-alpha-self-audit.md) | First-party security review of my own Django + Channels + Midtrans equity-analysis platform: verified controls, cross-protocol entitlement drift, webhook type confusion, and hardening patterns. |
| [`playbooks/`](playbooks/) | [01 Web/API AuthZ & Business Logic](playbooks/01-web-api-authz-business-logic.md)<br>[02 Android & Flutter Static Audit](playbooks/02-android-flutter-static-audit.md)<br>[03 Supabase & BaaS Hardening](playbooks/03-supabase-baas-security.md)<br>[04 AI-Assisted Pentesting Workflows](playbooks/04-ai-assisted-pentesting-workflow.md) | Structured, anonymized audit checklists and defensive engineering patterns distilled from real-world security reviews and LLM-agent evaluations. |
| [`labs/`](labs/) | 9 runnable FastAPI + `pytest` micro-labs | Reproducible local demonstrations comparing insecure baselines against hardened fixes:<br>1. BOLA via client-supplied ID vs. JWT claim binding<br>2. OTP rate-limit TOCTOU race condition vs. atomic guard<br>3. Payment webhook JSON type confusion & constant-time HMAC<br>4. HTTP vs. WebSocket entitlement / paywall drift<br>5. Server-generated OTP, phone binding & HMAC-signed tokens<br>6. Sealed session cookie integrity & Origin enforcement<br>7. SSRF URL/IP & redirect-hop validator<br>8. Credentialed CORS reflection vs. exact allowlist<br>9. Bounded pagination (CWE-770), safe HTML rendering & NUL-byte hygiene |
| [`tools/`](tools/) | [`apk_surface_triage.py`](tools/apk_surface_triage.py)<br>[`js_graphql_extractor.py`](tools/js_graphql_extractor.py) | Lightweight, dependency-free Python static-analysis CLIs (with unit tests) for auditing Android manifest/XML configs and frontend JS bundles. |
| [`templates/`](templates/) | [Responsible Disclosure Report Template](templates/responsible-disclosure-report.md) | Structured vulnerability reporting template emphasizing scope boundaries, minimal non-destructive reproduction, negative controls, and actionable remediation. |

---

## Quick Start

All labs and static-analysis tools run locally with Python 3.10+ and require zero external network calls.

```bash
# 1. Install lab dependencies (tools/ uses Python stdlib only)
pip install -r labs/requirements.txt

# 2. Run all vulnerable-vs-fixed security labs and CLI tool tests
pytest -v
```

### Run the Defensive CLI Tools

```bash
# Audit an unpacked APK/XML directory or .apk archive for manifest/config issues
python tools/apk_surface_triage.py path/to/unpacked_apk_or_file.apk --json

# Recover GraphQL operations, API routes, and source-map leaks from local JS bundles
python tools/js_graphql_extractor.py path/to/dist_js_dir --json
```

---

## Design Principles

1. **Remediation-first:** Every vulnerability pattern documented here is paired with a concrete fix and an automated regression test proving both the failure mode and the mitigation.
2. **Strict sanitization:** No third-party target names, live endpoints, credentials, tokens, or unpatched third-party findings appear anywhere in this repository. All third-party patterns are generalized into synthetic, local-only labs.
3. **Human-verified evidence:** When evaluating LLM-driven security agents (see [Playbook 04](playbooks/04-ai-assisted-pentesting-workflow.md)), every claim requires deterministic reproduction and explicit negative controls—never unverified scanner output.

---

## Ethical Use & Disclaimer

All playbooks, tools, templates, and lab examples in this repository are provided strictly for **educational purposes, defensive engineering, and authorized security assessments** on systems you own or have explicit written permission to test. Do not run security tests against unauthorized third-party infrastructure.

## License

Released under the [MIT License](LICENSE).
