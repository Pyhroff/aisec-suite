"""Minimal SARIF 2.1.0 writer so findings show up in GitHub code scanning."""
from __future__ import annotations

import re

from aisec import __version__
from aisec.model import Finding

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub ranks code-scanning alerts by this CVSS-like number (>=9 critical, 7-8.9 high, 4-6.9 medium, <4 low).
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
_HELP = {
    "mcpaudit": "https://github.com/Pyhroff/aisec-suite",
    "memsentry": "https://github.com/Pyhroff/aisec-suite",
    "ragsentry": "https://github.com/Pyhroff/aisec-suite",
    "specprove": "https://github.com/Pyhroff/specprove-sec",
    "weightspecter": "https://github.com/Pyhroff/weightspecter",
    "tokenspecter": "https://github.com/Pyhroff/tokenspecter",
    "circuitshield": "https://github.com/Pyhroff/circuitshield",
    "attestinfer": "https://github.com/Pyhroff/attestinfer",
}


def _rule_id(f: Finding) -> str:
    return f"{f.scanner}/" + re.sub(r"[^A-Za-z0-9_.-]+", "-", f.rule).strip("-").lower()


def to_sarif(findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = _rule_id(f)
        if rid not in rules:
            rule_obj: dict = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f.rule},
                "helpUri": _HELP.get(f.scanner, "https://github.com/Pyhroff/aisec-suite"),
                "properties": {
                    "scanner": f.scanner,
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "tags": ["security", "ai-security", f.scanner],
                },
            }
            if f.remediation:
                rule_obj["help"] = {"text": f.remediation, "markdown": f"**Remediation:** {f.remediation}"}
            rules[rid] = rule_obj
        results.append({
            "ruleId": rid,
            "level": _LEVEL[f.severity],
            "message": {"text": f.message + (f" [{f.evidence}]" if f.evidence else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file.replace("\\", "/")},
                                                "region": {"startLine": max(1, f.line)}}}],
            "partialFingerprints": {"aisec/v1": f.fingerprint},
            "properties": {
                "severity": f.severity,
                "scanner": f.scanner,
                "confidence": f.confidence,
                "target": f.target,
                "remediation": f.remediation,
                "category": (
                    "maintainability"
                    if f.rule.startswith("maintainability:")
                    else "review-aid"
                    if f.rule.startswith(("structural_poisoning:", "description_scan:", "instruction_injection:", "retrieval_manipulation:"))
                    else "security"
                ),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "aisec-suite", "version": __version__,
                                      "informationUri": "https://github.com/Pyhroff", "rules": list(rules.values())}},
                  "results": results}],
    }
