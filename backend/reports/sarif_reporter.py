from __future__ import annotations

import json
from pathlib import Path

from models import Finding, ScanSession


def _level_from_severity(severity: str) -> str:
    mapping = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "none",
    }
    return mapping.get(severity.upper(), "warning")


def _normalize_artifact_uri(file_path: str) -> str:
    normalized = file_path.replace("\\", "/")
    # SARIF validators expect relative URI references here by default.
    return normalized.lstrip("/")


def generate_sarif_report(scan: ScanSession, findings: list[Finding], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for finding in findings:
        rule_id = finding.cwe_id or f"{finding.module}:{finding.title}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "properties": {
                    "tags": [finding.module],
                    "security-severity": finding.severity,
                },
            }

        result: dict[str, object] = {
            "ruleId": rule_id,
            "level": _level_from_severity(finding.severity),
            "message": {"text": f"{finding.title} — {finding.evidence}"},
        }
        if finding.file_path:
            region: dict[str, object] = {}
            if finding.line_number is not None:
                region["startLine"] = finding.line_number
            physical_location = {
                "artifactLocation": {"uri": _normalize_artifact_uri(finding.file_path)},
                "region": region,
            }
            result["locations"] = [{"physicalLocation": physical_location}]

        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VaultScan",
                        "version": "1.0.0",
                        "informationUri": "https://example.com/vaultscan",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": scan.id},
                "results": results,
            }
        ],
    }

    output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return output_path
