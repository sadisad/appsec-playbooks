#!/usr/bin/env python3
"""Static Android manifest, Network Security Config, and resource triage CLI.

Audits unpacked APK directories (e.g., apktool / JADX output) or ZIP/APK archives
containing plain-text XML/JSON resources for high-signal mobile AppSec issues.
Uses Python standard library only and performs zero network calls.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

NON_PROD_URL_RE = re.compile(
    r"""(?i)\bhttps?://[a-z0-9._-]*(?:\b|[-.])(dev|uat|staging|stg|preprod|sandbox)(?:\b|[-.])[a-z0-9._:/?=&%-]*"""
)

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    message: str
    evidence: str


def _attr(elem: ET.Element, name: str) -> str | None:
    return elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(name)


def audit_manifest_xml(xml_text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings

    app = root.find("application")
    if app is not None:
        if (_attr(app, "debuggable") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-MANIFEST-DEBUGGABLE",
                    severity="high",
                    file=rel_path,
                    message="Application has android:debuggable='true' enabled.",
                    evidence="application@android:debuggable=true",
                )
            )
        if (_attr(app, "allowBackup") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-MANIFEST-ALLOW-BACKUP",
                    severity="low",
                    file=rel_path,
                    message="Application permits ADB/cloud backup (android:allowBackup='true').",
                    evidence="application@android:allowBackup=true",
                )
            )
        if (_attr(app, "usesCleartextTraffic") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-MANIFEST-CLEARTEXT",
                    severity="medium",
                    file=rel_path,
                    message="Application allows cleartext HTTP traffic globally.",
                    evidence="application@android:usesCleartextTraffic=true",
                )
            )

        for tag in COMPONENT_TAGS:
            for comp in app.findall(tag):
                comp_name = _attr(comp, "name") or "<unnamed>"
                exported = (_attr(comp, "exported") or "").lower()
                permission = _attr(comp, "permission")
                has_intent_filter = comp.find("intent-filter") is not None

                is_launcher = False
                for intent_filter in comp.findall("intent-filter"):
                    for action in intent_filter.findall("action"):
                        if _attr(action, "name") == "android.intent.action.MAIN":
                            is_launcher = True
                    for data in intent_filter.findall("data"):
                        host = _attr(data, "host") or ""
                        scheme = _attr(data, "scheme") or ""
                        if host.startswith("*.") or host == "*":
                            findings.append(
                                Finding(
                                    rule_id="ANDROID-DEEPLINK-WILDCARD-HOST",
                                    severity="high",
                                    file=rel_path,
                                    message=f"Component '{comp_name}' registers a wildcard deep-link host.",
                                    evidence=f"scheme={scheme or '*'} host={host}",
                                )
                            )

                if exported == "true" and not permission and not is_launcher:
                    findings.append(
                        Finding(
                            rule_id="ANDROID-EXPORTED-UNPROTECTED",
                            severity="medium",
                            file=rel_path,
                            message=f"Exported {tag} '{comp_name}' has no android:permission guard.",
                            evidence=f"<{tag} name='{comp_name}' exported='true' intent_filter={has_intent_filter}>",
                        )
                    )
    return findings


def audit_network_security_config(xml_text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings

    if root.tag != "network-security-config":
        return findings

    for elem in root.iter():
        if elem.tag in ("base-config", "domain-config"):
            if (elem.attrib.get("cleartextTrafficPermitted") or "").lower() == "true":
                findings.append(
                    Finding(
                        rule_id="ANDROID-NSC-CLEARTEXT",
                        severity="medium",
                        file=rel_path,
                        message=f"Network Security Config permits cleartext traffic in <{elem.tag}>.",
                        evidence=f"<{elem.tag} cleartextTrafficPermitted='true'>",
                    )
                )
            for cert in elem.findall("./trust-anchors/certificates"):
                if (cert.attrib.get("src") or "").lower() == "user":
                    findings.append(
                        Finding(
                            rule_id="ANDROID-NSC-USER-CA",
                            severity="high",
                            file=rel_path,
                            message=f"User-installed CA certificates trusted inside production <{elem.tag}>.",
                            evidence=f"<{elem.tag}><trust-anchors><certificates src='user'/>",
                        )
                    )
    return findings


def audit_non_prod_urls(text: str, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for match in NON_PROD_URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;\"'<>)}")
        if url in seen:
            continue
        seen.add(url)
        findings.append(
            Finding(
                rule_id="ANDROID-NONPROD-URL-IN-CONFIG",
                severity="medium",
                file=rel_path,
                message="Non-production (dev/uat/staging/sandbox) URL embedded in resource/config file.",
                evidence=url,
            )
        )
    return findings


def scan_text_artifact(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    name = Path(rel_path).name.lower()
    if name == "androidmanifest.xml":
        findings.extend(audit_manifest_xml(text, rel_path))
    if rel_path.lower().endswith(".xml"):
        findings.extend(audit_network_security_config(text, rel_path))
    if rel_path.lower().endswith((".xml", ".json", ".properties", ".txt")):
        findings.extend(audit_non_prod_urls(text, rel_path))
    return findings


def scan_target(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file() and target.suffix.lower() in (".apk", ".zip"):
        with zipfile.ZipFile(target, "r") as zf:
            for member in zf.namelist():
                if not member.lower().endswith((".xml", ".json", ".properties", ".txt")):
                    continue
                raw = zf.read(member)
                # Skip Android binary AXML (magic 0x0003 0x0008) cleanly
                if raw[:4] == b"\x03\x00\x08\x00":
                    continue
                text = raw.decode("utf-8", errors="ignore")
                findings.extend(scan_text_artifact(member, text))
    elif target.is_dir():
        for file_path in sorted(target.rglob("*")):
            if not file_path.is_file():
                continue
            if file_path.suffix.lower() not in (".xml", ".json", ".properties", ".txt"):
                continue
            raw = file_path.read_bytes()
            if raw[:4] == b"\x03\x00\x08\x00":
                continue
            rel_path = file_path.relative_to(target).as_posix()
            findings.extend(scan_text_artifact(rel_path, raw.decode("utf-8", errors="ignore")))
    elif target.is_file():
        findings.extend(scan_text_artifact(target.name, target.read_text(encoding="utf-8", errors="ignore")))
    else:
        raise FileNotFoundError(f"Target not found: {target}")

    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.file, f.evidence))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static Android manifest/XML/config AppSec triage tool.")
    parser.add_argument("target", type=Path, help="Path to unpacked APK directory, XML/JSON file, or ZIP/APK archive.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        default=None,
        help="Return exit code 2 if any finding meets or exceeds this severity (CI gate mode).",
    )
    args = parser.parse_args(argv)

    findings = scan_target(args.target)
    if args.as_json:
        print(json.dumps({"target": str(args.target), "count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"Scanned: {args.target} | Findings: {len(findings)}")
        for f in findings:
            print(f"[{f.severity.upper():6}] {f.rule_id} ({f.file}) — {f.message} | {f.evidence}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
