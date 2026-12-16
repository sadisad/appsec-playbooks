#!/usr/bin/env python3
"""Static JavaScript bundle analyzer for GraphQL operations, API routes, and source-map hygiene.

Inspects local frontend build directories (e.g., dist/, build/, .next/static/) to:
  1. Recover GraphQL operation names (query/mutation/subscription) embedded in client code.
  2. Inventory referenced API routes (/api/..., /v1/..., /graphql, /rest/v1/..., /functions/v1/...).
  3. Flag exposed production sourceMappingURL directives and .js.map files.

Uses Python standard library only and performs zero network calls.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

GRAPHQL_OP_RE = re.compile(
    r"""\b(?P<kind>query|mutation|subscription)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{"""
)

API_PATH_RE = re.compile(
    r"""["'`](?P<path>/(?:api|v[1-9]|graphql|rest/v[1-9]|functions/v[1-9]|webhooks)(?:/[A-Za-z0-9_.:{}-]+)*)["'`]"""
)

SOURCEMAP_COMMENT_RE = re.compile(r"""//[#@]\s*sourceMappingURL=(?P<url>\S+)""")


def analyze_js_text(text: str) -> dict[str, Any]:
    operations: dict[str, set[str]] = {"query": set(), "mutation": set(), "subscription": set()}
    for m in GRAPHQL_OP_RE.finditer(text):
        operations[m.group("kind")].add(m.group("name"))

    api_paths = {m.group("path") for m in API_PATH_RE.finditer(text)}
    sourcemaps = [m.group("url") for m in SOURCEMAP_COMMENT_RE.finditer(text)]

    return {
        "graphql_operations": {k: sorted(v) for k, v in operations.items()},
        "api_paths": sorted(api_paths),
        "sourcemap_directives": sorted(set(sourcemaps)),
    }


def scan_bundles(target: Path) -> dict[str, Any]:
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    js_files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".js", ".mjs", ".cjs"))
    map_files = [] if target.is_file() else sorted(p.relative_to(target).as_posix() for p in target.rglob("*.map") if p.is_file())

    agg_ops: dict[str, set[str]] = {"query": set(), "mutation": set(), "subscription": set()}
    agg_paths: set[str] = set()
    sourcemap_refs: list[dict[str, str]] = []

    for js_file in js_files:
        text = js_file.read_text(encoding="utf-8", errors="ignore")
        res = analyze_js_text(text)
        for kind in agg_ops:
            agg_ops[kind].update(res["graphql_operations"][kind])
        agg_paths.update(res["api_paths"])
        rel = js_file.name if target.is_file() else js_file.relative_to(target).as_posix()
        for ref in res["sourcemap_directives"]:
            sourcemap_refs.append({"file": rel, "sourcemap": ref})

    return {
        "target": str(target),
        "js_files_scanned": len(js_files),
        "graphql_operations": {k: sorted(v) for k, v in agg_ops.items()},
        "api_paths": sorted(agg_paths),
        "sourcemap_directives": sourcemap_refs,
        "present_map_files": map_files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze local JS bundles for GraphQL ops, API routes, and source maps.")
    parser.add_argument("target", type=Path, help="Path to a JS file or frontend build directory.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    parser.add_argument(
        "--fail-on-sourcemaps",
        action="store_true",
        help="Return exit code 2 if any sourceMappingURL directive or .map file is present (CI gate mode).",
    )
    args = parser.parse_args(argv)

    report = scan_bundles(args.target)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        ops = report["graphql_operations"]
        print(
            f"Scanned {report['js_files_scanned']} JS file(s) in {args.target}\n"
            f"  GraphQL queries ({len(ops['query'])}): {', '.join(ops['query']) or 'none'}\n"
            f"  GraphQL mutations ({len(ops['mutation'])}): {', '.join(ops['mutation']) or 'none'}\n"
            f"  GraphQL subscriptions ({len(ops['subscription'])}): {', '.join(ops['subscription']) or 'none'}\n"
            f"  API paths ({len(report['api_paths'])}): {', '.join(report['api_paths']) or 'none'}\n"
            f"  Source map directives: {len(report['sourcemap_directives'])} | .map files present: {len(report['present_map_files'])}"
        )

    if args.fail_on_sourcemaps and (report["sourcemap_directives"] or report["present_map_files"]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
