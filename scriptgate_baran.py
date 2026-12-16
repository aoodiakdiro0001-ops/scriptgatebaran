#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scriptgate_baran.py - inspect npm install scripts before you approve them.

pnpm approve-builds shows you package names. This reads the actual
preinstall/install/postinstall scripts (and the files they call) from
node_modules, classifies them against deterministic signatures, and writes the
onlyBuiltDependencies allowlist you can paste into pnpm-workspace.yaml.

Python 3.8+ standard library only. No network, and it never executes a script.

Usage:
    python3 scriptgate_baran.py --node-modules ./node_modules
    python3 scriptgate_baran.py --json --gated-out pnpm-gated.yaml
    python3 scriptgate_baran.py --allow-medium
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from signatures import LEVEL_ORDER, classify, decision  # noqa: E402

VERSION = "1.0.0"
SCRIPT_KEYS = ("preinstall", "install", "postinstall")
MAX_FILE_BYTES = 200 * 1024
FILE_REF = re.compile(r"[\w./-]+\.(?:js|mjs|cjs|sh|py)")


# ------------------------------------------------------------------- scanning
def iter_packages(node_modules):
    if not os.path.isdir(node_modules):
        return
    for name in sorted(os.listdir(node_modules)):
        if name.startswith("."):
            continue
        path = os.path.join(node_modules, name)
        if name.startswith("@") and os.path.isdir(path):
            for sub in sorted(os.listdir(path)):
                candidate = os.path.join(path, sub)
                if os.path.isdir(candidate):
                    yield candidate
        elif os.path.isdir(path):
            yield path


def read_text(path, limit=MAX_FILE_BYTES):
    try:
        if os.path.getsize(path) > limit:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                return fh.read(limit)
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def read_package(package_dir):
    path = os.path.join(package_dir, "package.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def referenced_files(script_text, package_dir):
    files = []
    for match in FILE_REF.finditer(script_text):
        relative = match.group(0)
        full = os.path.join(package_dir, relative)
        if os.path.isfile(full) and full not in files:
            files.append(full)
    return files


def scan_package(package_dir):
    data = read_package(package_dir)
    if not data:
        return None
    scripts = {key: str(value) for key, value in (data.get("scripts") or {}).items()
               if key in SCRIPT_KEYS}
    if not scripts:
        return None
    combined = "\n".join(scripts.values())
    scanned_files = []
    for path in referenced_files(combined, package_dir):
        combined += "\n" + read_text(path)
        scanned_files.append(os.path.relpath(path, package_dir))
    indicators, level = classify(combined)
    return {
        "name": data.get("name") or os.path.basename(package_dir),
        "version": data.get("version") or "?",
        "scripts": sorted(scripts),
        "files": scanned_files,
        "indicators": indicators,
        "level": level,
        "decision": decision(level),
    }


def scan(node_modules):
    results = []
    for package_dir in iter_packages(node_modules):
        result = scan_package(package_dir)
        if result:
            results.append(result)
    order = {name: index for index, name in enumerate(LEVEL_ORDER)}
    results.sort(key=lambda item: (-order.get(item["level"], 0), item["name"]))
    return results


# --------------------------------------------------------------------- output
def safe_list(results, allow_medium=False):
    allowed = []
    for item in results:
        if item["level"] == "LOW" or (allow_medium and item["level"] == "MEDIUM"):
            allowed.append(item["name"])
    return sorted(set(allowed))


def yaml_snippet(names, key="onlyBuiltDependencies"):
    lines = ["# paste into pnpm-workspace.yaml", key + ":"]
    lines += ["  - " + name for name in names]
    return "\n".join(lines) + "\n"


def render(results, allowed):
    counts = {}
    for item in results:
        counts[item["level"]] = counts.get(item["level"], 0) + 1
    lines = ["ScriptGateBaran %s - postinstall gate" % VERSION, "=" * 58,
             "scanned %d package(s) with install scripts" % len(results),
             " · ".join("%s %d" % (level, counts.get(level, 0))
                        for level in reversed(LEVEL_ORDER))]
    for item in results:
        if item["level"] == "LOW":
            continue
        lines.append("")
        lines.append("[%s] %s@%s  %s" % (item["level"], item["name"], item["version"],
                                          ",".join(item["scripts"])))
        lines.append("    indicators: " + ", ".join(item["indicators"]))
        if item["files"]:
            lines.append("    files read: " + ", ".join(item["files"][:4]))
        lines.append("    -> " + item["decision"])
    lines.append("")
    lines.append("safe allowlist: %d package(s)" % len(allowed))
    return "\n".join(lines)


# ------------------------------------------------------------------------ CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scriptgate_baran.py",
        description="Classify npm install scripts and emit a pnpm allowlist.")
    parser.add_argument("--version", action="version", version="ScriptGateBaran " + VERSION)
    parser.add_argument("--node-modules", default="node_modules")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--gated-out", default=None,
                        help="write the pnpm YAML snippet to this file")
    parser.add_argument("--key", default="onlyBuiltDependencies",
                        choices=["onlyBuiltDependencies", "allowBuilds"])
    parser.add_argument("--allow-medium", action="store_true")
    parser.add_argument("--no-fail", action="store_true")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.node_modules):
        print("node_modules not found: " + args.node_modules, file=sys.stderr)
        return 2

    results = scan(args.node_modules)
    allowed = safe_list(results, allow_medium=args.allow_medium)
    snippet = yaml_snippet(allowed, key=args.key)
    if args.gated_out:
        with open(args.gated_out, "w", encoding="utf-8") as fh:
            fh.write(snippet)

    if args.json:
        print(json.dumps({"tool": "scriptgate", "version": VERSION,
                          "packages": results, "allowlist": allowed,
                          "yaml": snippet}, ensure_ascii=False, indent=2))
    else:
        print(render(results, allowed))
        if args.gated_out:
            print("yaml: " + os.path.abspath(args.gated_out))
        else:
            print("\n" + snippet)

    has_block = any(item["decision"] == "block" for item in results)
    return 0 if args.no_fail or not has_block else 1


if __name__ == "__main__":
    sys.exit(main())
