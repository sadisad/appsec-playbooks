# Playbook 02: Android & Flutter Mobile Static Security Audit

A structured static-analysis methodology for auditing Android applications—including native Kotlin/Java builds, React Native (Hermes), Flutter AOT (`libapp.so`), and packed/split XAPK distributions—aligned with OWASP MASVS.

---

## 1. Artifact Provenance & Unpacking Checklist

Before drawing any security conclusion from a mobile binary, establish exact artifact completeness:

- Record **package name**, `versionName`, `versionCode`, `minSdk`/`targetSdk`, APK Signing Scheme (`v1`/`v2`/`v3`), and **SHA-256** digest.
- **Handle split APKs / XAPKs properly:** Modern Play Store distributions split `base.apk` from architecture splits (`split_config.arm64_v8a.apk`) and resource splits. If `lib/` is absent in `base.apk`, native libraries (such as Flutter's `libapp.so` or packer runtime `.so` files) live in the architecture split.
- **Identify runtime stack & obfuscation early:**
  - `lib/arm64-v8a/libflutter.so` + `libapp.so` → **Flutter AOT** (use Blutter / symbol & object-pool inspection rather than expecting app logic in `classes.dex`).
  - `assets/index.android.bundle` (Hermes bytecode header) → **React Native Hermes** (disassemble with `hbctool` / `hermes-dec`).
  - Encrypted DEX blobs (`assets/*.dat` + native loader) or `enc!`-prefixed resource strings → **Commercial packer/obfuscator**. Explicitly document what *can* still be audited (manifest, XML configs, Remote Config defaults, third-party SDKs) vs. what remains *unverified* without dynamic instrumentation.

---

## 2. Manifest, Deep-Link & Exported Component Surface

Use [`tools/apk_surface_triage.py`](../tools/apk_surface_triage.py) on unpacked manifest/resource XMLs, then manually inspect high-risk components:

| Check | High-Risk Pattern | Security Impact | Remediation |
|---|---|---|---|
| **Build hardening** | `android:debuggable="true"` or `android:allowBackup="true"` without `fullBackupContent` exclusions | Arbitrary runtime attachment / local data extraction via backup | Set `debuggable=false` in release; disable backup or exclude tokens/DBs |
| **Network Security Config** | `cleartextTrafficPermitted="true"`, missing pinning on sensitive flows, or `<certificates src="user"/>` outside `<debug-overrides>` | MITM interception on hostile Wi-Fi / compromised device trust store | Block cleartext globally; restrict user CAs strictly to `<debug-overrides>` |
| **Wildcard deep-link hosts** | `<data android:scheme="https" android:host="*.example.com" />` on launcher or router activities | Any vulnerable, legacy, or takeable-over subdomain becomes an entry point into authenticated app routes | Replace wildcards with explicit host allowlists + verified Android App Links (`autoVerify="true"`) |
| **Exported WebView / Bridge Activities** | `android:exported="true"` without `android:permission` accepting arbitrary `url` intent extras or custom schemes (`myapp://open?url=...`) | In-app phishing, session cookie/header theft, or JavaScript bridge invocation (`@JavascriptInterface`) | Mark internal WebView activities `exported="false"`; validate scheme (`https` only) and exact host allowlist before `loadUrl()` |
| **Exported OTP / Auth Receivers** | Exported BroadcastReceivers or Activities handling OAuth callbacks or SMS/WhatsApp OTP auto-read without caller verification | Intent spoofing or auth-code interception by malicious co-installed apps | Restrict exports, enforce PKCE + state binding, and validate intent origins |

---

## 3. Non-Production Leaks in Remote Config & Resources

A recurring production mistake is baking **dev, UAT, or sandbox origins** into release resources—especially Firebase Remote Config default XMLs (`res/xml/*remote_config*.xml`) or flavor configs:

- **WebView `trust_host` allowlists containing dev/UAT/sandbox domains:** If a production app's WebView trusts `dev.*`, `uat.*`, or `sandbox.*` origins, a weaker non-prod host (often lacking WAF/CDN or auth hardening) gains trusted script execution inside the authenticated mobile WebView.
- **Production routes pointing to staging APIs:** Check `res/values/strings.xml`, `res/xml/*.xml`, and `assets/*.json` for `dev`, `uat`, `staging`, `preprod`, or `sandbox` URLs.
- **Fix:** Gate non-production hosts behind build-variant Gradle flavors (`debug`/`staging` only) and add a CI check (such as `apk_surface_triage.py`) that fails release builds if any `dev`/`uat`/`staging`/`sandbox` hostname appears in release XML configs.

---

## 4. Client-Side Secrets & Signing Key Misconceptions

### Distinguishing Real Secrets from Public Client Identifiers
Avoid false-positive bloat in mobile reports:
- **Usually public by design (informational unless misconfigured):** Firebase Web/Android API keys (`AIza...`), Sentry DSNs, analytics project IDs, and payment gateway *client/publishable* keys. **Always verify actual restrictions** (e.g., whether Google API keys restrict Places/Maps usage, or whether Firebase RTDB/Firestore/Storage/Auth sign-up are locked) before rating severity.
- **High-severity real secrets in client binaries:**
  - Hardcoded **HTTP Basic credentials** or static bearer tokens guarding backend/admin APIs.
  - Hardcoded **payment gateway server keys**, private webhook secrets, or cloud storage write keys.
  - **Embedded HMAC request-signing secrets** inside `libapp.so` / DEX / JS bundles that the backend treats as a substitute for per-user authorization.

### Defensive Principle
> **Never equate client-side obfuscation or static request signing with authentication or authorization.**  
> Anything shipped inside an APK or IPA can be recovered statically or dynamically. Request signatures or app attestation (Play Integrity / App Attest) are defense-in-depth anti-abuse signals—**never** a replacement for server-enforced per-user session tokens and object-level access control.

---

## 5. Flutter AOT (`libapp.so`) Quick Reference

1. Extract `lib/arm64-v8a/libapp.so` and `libflutter.so` from the base APK or arm64 split.
2. Inspect Dart object pool strings, route tables, API base URLs, custom headers (`X-Signature`, `X-Device`, `X-Api-Key`), and certificate-pinning configuration using Dart AOT analysis tools (e.g., Blutter).
3. Cross-check every discovered mobile API base host against the authorized engagement scope before sending any live request—mobile binaries frequently reference out-of-scope third-party SDK endpoints or separate backend domains.
