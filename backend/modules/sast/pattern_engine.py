from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    cwe: str
    pattern: str
    remediation: str
    languages: tuple[str, ...]


def load_rules(rule_file: Path) -> list[Rule]:
    payload = yaml.safe_load(rule_file.read_text(encoding="utf-8")) or {}
    rules_data = payload.get("rules", [])
    rules: list[Rule] = []
    for entry in rules_data:
        rules.append(
            Rule(
                id=str(entry["id"]),
                title=str(entry["title"]),
                description=str(entry["description"]),
                severity=str(entry["severity"]).upper(),
                cwe=str(entry.get("cwe", "")),
                pattern=str(entry["pattern"]),
                remediation=str(entry["remediation"]),
                languages=tuple(entry.get("languages", [])),
            )
        )
    return rules


def scan_text_for_rules(text: str, rules: list[Rule]) -> list[tuple[int, Rule, str]]:
    findings: list[tuple[int, Rule, str]] = []
    lines = text.splitlines()
    for line_number, line in enumerate(lines, start=1):
        for rule in rules:
            if re.search(rule.pattern, line):
                findings.append((line_number, rule, line.strip()))
    return findings
