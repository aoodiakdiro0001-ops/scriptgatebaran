# -*- coding: utf-8 -*-
"""Deterministic signatures for install-script risk."""
import math
import re

INDICATORS = [
    ("network", re.compile(
        r"\bcurl\b|\bwget\b|fetch\s*\(|https?://|http\.request|net\.connect|"
        r"\baxios\b|node-fetch|\bdns\.", re.I)),
    ("sensitive-files", re.compile(
        r"\.npmrc|\.ssh\b|id_rsa|id_ed25519|\.aws\b|(?<![\w.])\.env\b|process\.env|"
        r"\.claude\b|\.vscode\b|homedir\s*\(|/etc/passwd|keychain|\.netrc", re.I)),
    ("obfuscation", re.compile(
        r"\beval\s*\(|new\s+Function\s*\(|Buffer\.from\s*\([^)]*base64|atob\s*\(|"
        r"fromCharCode", re.I)),
    ("persistence", re.compile(
        r"\.claude/|\.vscode/tasks\.json|\.bashrc|\.zshrc|LaunchAgents|crontab|"
        r"\.config/autostart", re.I)),
    ("process-exec", re.compile(
        r"child_process|execSync|\bexec\s*\(|spawn\s*\(|os\.system|subprocess", re.I)),
]
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
QUOTED = re.compile(r"[\"']([^\"']{40,})[\"']")
LEVEL_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def shannon(text):
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def max_string_entropy(text):
    values = [shannon(match.group(1)) for match in QUOTED.finditer(text)]
    return max(values) if values else 0.0


def classify(text):
    """Return (indicator names, level). Deterministic, no execution."""
    hits = [name for name, pattern in INDICATORS if pattern.search(text)]
    if BASE64_BLOB.search(text) and "obfuscation" not in hits:
        hits.append("obfuscation")
    if max_string_entropy(text) >= 4.5 and "obfuscation" not in hits:
        hits.append("high-entropy")
    return hits, level_for(hits)


def level_for(hits):
    found = set(hits)
    if "persistence" in found:
        return "CRITICAL"
    if "network" in found and "sensitive-files" in found:
        return "CRITICAL"
    if "obfuscation" in found and found & {"network", "sensitive-files"}:
        return "CRITICAL"
    if found & {"network", "sensitive-files"}:
        return "HIGH"
    if found & {"obfuscation", "high-entropy", "process-exec"}:
        return "MEDIUM"
    return "LOW"


def decision(level):
    return "allow" if level == "LOW" else ("review" if level == "MEDIUM" else "block")
