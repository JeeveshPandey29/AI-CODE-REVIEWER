"""OASIS SARIF 2.1.0 report exporter (GitHub Code Scanning & VS Code compatible)."""

from __future__ import annotations

import json
from typing import Any

from ai_code_reviewer.models import ScanReport, Severity

_SEV_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEV_TO_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
    Severity.INFO: "1.0",
}


def render_sarif(report: ScanReport) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        rule_id = f.rule_id or f"{f.source}-{(f.cwe or 'finding').lower()}"
        if rule_id not in rules_map:
            tags = ["security"]
            if f.cwe:
                tags.append(f"external/cwe/{f.cwe.lower()}")
            if f.owasp:
                tags.append(f.owasp)
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", "_").replace(".", "_"),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description[:1000]},
                "defaultConfiguration": {"level": _SEV_TO_SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {
                    "tags": tags,
                    "security-severity": _SEV_TO_SCORE.get(f.severity, "5.0"),
                },
            }

        region: dict[str, Any] = {"startLine": f.line}
        if f.end_line and f.end_line >= f.line:
            region["endLine"] = f.end_line
        if f.column and f.column >= 1:
            region["startColumn"] = f.column
        if f.evidence:
            region["snippet"] = {"text": f.evidence}

        msg_text = f.description
        if f.suggested_fix:
            msg_text += f" Suggested fix: {f.suggested_fix}"

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEV_TO_SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": region,
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint or f.compute_fingerprint()},
            "properties": {
                "cwe": f.cwe,
                "owasp": f.owasp,
                "confidence": f.confidence.value,
                "confidenceScore": f.confidence_score,
                "source": f.source,
                "evidenceVerified": f.evidence_verified,
            },
        }
        results.append(result)

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI Code Reviewer",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/local/ai-code-reviewer",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
