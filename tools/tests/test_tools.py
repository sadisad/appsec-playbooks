"""Unit tests for apk_surface_triage.py and js_graphql_extractor.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import zipfile
from pathlib import Path


def _load_tool(filename: str, mod_name: str):
    path = Path(__file__).resolve().parents[1] / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


apk_tool = _load_tool("apk_surface_triage.py", "apk_surface_triage")
js_tool = _load_tool("js_graphql_extractor.py", "js_graphql_extractor")


def test_apk_triage_detects_manifest_nsc_and_nonprod_urls(tmp_path: Path, capsys) -> None:
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
    <activity android:name=".MainLauncher" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
      <intent-filter>
        <data android:scheme="https" android:host="*.example.test" />
      </intent-filter>
    </activity>
    <activity android:name=".WebBridgeActivity" android:exported="true" />
    <service android:name=".ProtectedSyncService" android:exported="true" android:permission="com.demo.PERM" />
  </application>
</manifest>
"""
    nsc = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
"""
    remote_cfg = """<?xml version="1.0" encoding="utf-8"?>
<defaultsMap>
  <entry>
    <key>trust_host</key>
    <value>https://redirect-uat.example.test/webview https://api-staging.example.test</value>
  </entry>
</defaultsMap>
"""
    (tmp_path / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
    (tmp_path / "res" / "xml").mkdir(parents=True)
    (tmp_path / "res" / "xml" / "network_security_config.xml").write_text(nsc, encoding="utf-8")
    (tmp_path / "res" / "xml" / "remote_config_defaults.xml").write_text(remote_cfg, encoding="utf-8")

    exit_code = apk_tool.main([str(tmp_path), "--json", "--fail-on", "high"])
    assert exit_code == 2

    output = json.loads(capsys.readouterr().out)
    rule_ids = {f["rule_id"] for f in output["findings"]}
    assert "ANDROID-MANIFEST-DEBUGGABLE" in rule_ids
    assert "ANDROID-MANIFEST-ALLOW-BACKUP" in rule_ids
    assert "ANDROID-MANIFEST-CLEARTEXT" in rule_ids
    assert "ANDROID-DEEPLINK-WILDCARD-HOST" in rule_ids
    assert "ANDROID-EXPORTED-UNPROTECTED" in rule_ids
    assert "ANDROID-NSC-CLEARTEXT" in rule_ids
    assert "ANDROID-NSC-USER-CA" in rule_ids
    assert "ANDROID-NONPROD-URL-IN-CONFIG" in rule_ids

    # ProtectedSyncService has android:permission and must not be flagged
    exported_msgs = [f["message"] for f in output["findings"] if f["rule_id"] == "ANDROID-EXPORTED-UNPROTECTED"]
    assert len(exported_msgs) == 1
    assert "WebBridgeActivity" in exported_msgs[0]


def test_apk_triage_scans_zip_archive_and_skips_binary_axml(tmp_path: Path) -> None:
    archive = tmp_path / "sample.apk"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-axml-bytes")
        zf.writestr("assets/config.json", '{"endpoint": "https://pay-sandbox.example.test/v1"}')

    findings = apk_tool.scan_target(archive)
    assert len(findings) == 1
    assert findings[0].rule_id == "ANDROID-NONPROD-URL-IN-CONFIG"
    assert findings[0].evidence == "https://pay-sandbox.example.test/v1"


def test_js_graphql_extractor_recovers_ops_routes_and_sourcemaps(tmp_path: Path, capsys) -> None:
    bundle = """
const Q1 = `query GetUserProfile($id: ID!) { user(id: $id) { id email } }`;
const M1 = `mutation UpdateCheckoutTotal($cartId: ID!) { updateCart(id: $cartId) { ok } }`;
const S1 = `subscription OnPriceTick { priceUpdated { symbol price } }`;
fetch("/api/v1/orders");
fetch("/rest/v1/app_settings");
fetch("/functions/v1/sync-catalog");
//# sourceMappingURL=main.abc123.js.map
"""
    (tmp_path / "main.abc123.js").write_text(bundle, encoding="utf-8")
    (tmp_path / "main.abc123.js.map").write_text('{"version":3}', encoding="utf-8")

    exit_code = js_tool.main([str(tmp_path), "--json", "--fail-on-sourcemaps"])
    assert exit_code == 2

    report = json.loads(capsys.readouterr().out)
    assert report["graphql_operations"]["query"] == ["GetUserProfile"]
    assert report["graphql_operations"]["mutation"] == ["UpdateCheckoutTotal"]
    assert report["graphql_operations"]["subscription"] == ["OnPriceTick"]
    assert "/api/v1/orders" in report["api_paths"]
    assert "/rest/v1/app_settings" in report["api_paths"]
    assert "/functions/v1/sync-catalog" in report["api_paths"]
    assert report["present_map_files"] == ["main.abc123.js.map"]
    assert report["sourcemap_directives"] == [{"file": "main.abc123.js", "sourcemap": "main.abc123.js.map"}]
