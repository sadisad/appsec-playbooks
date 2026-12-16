# Defensive Static-Analysis CLI Tools

Dependency-free Python 3.10+ utilities designed for local AppSec triage and CI release gates. Both tools operate strictly on **local files/build directories** and make zero network requests.

## 1. `apk_surface_triage.py`
Audits an unpacked Android APK directory (e.g., output of `apktool d` / JADX resources) or XML/JSON config tree for:
- Release hardening flags (`debuggable="true"`, `allowBackup="true"`, `usesCleartextTraffic="true"`)
- Network Security Config weaknesses (`cleartextTrafficPermitted="true"`, user CAs trusted outside `<debug-overrides>`)
- Exported components lacking `android:permission`
- Wildcard deep-link hosts (`android:host="*.example.com"`)
- Non-production URLs (`dev`, `uat`, `staging`, `preprod`, `sandbox`) embedded in release XML/JSON configs (e.g., Firebase Remote Config `trust_host` defaults)

```bash
python tools/apk_surface_triage.py ./unpacked_apk --json
python tools/apk_surface_triage.py ./unpacked_apk --fail-on high
```

## 2. `js_graphql_extractor.py`
Audits local frontend build artifacts (`dist/`, `.next/static/`, `build/`) to surface:
- Production source maps (`//# sourceMappingURL=...` directives and present `.js.map` files)
- Embedded GraphQL operation names (`query`, `mutation`, `subscription`) recoverable even when server introspection is disabled
- Referenced API paths (`/api/...`, `/v1/...`, `/graphql`, `/rest/v1/...`, `/functions/v1/...`)

```bash
python tools/js_graphql_extractor.py ./dist --json
python tools/js_graphql_extractor.py ./dist --fail-on-sourcemaps
```

## Running Tests

```bash
pytest tools/tests -v
```
