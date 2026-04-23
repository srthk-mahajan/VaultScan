from __future__ import annotations

import asyncio
from pathlib import Path

from models import Finding
from modules.common import build_finding
from modules.sast.ast_analyzer import analyze_python_file
from modules.sast.pattern_engine import Rule, load_rules, scan_text_for_rules

RULE_FILE_MAP: dict[str, tuple[str, ...]] = {
    "python.yaml": (".py",),
    "javascript.yaml": (".js", ".jsx", ".ts", ".tsx"),
    "php.yaml": (".php",),
}


def _load_rule_sets(base_dir: Path) -> dict[tuple[str, ...], list[Rule]]:
    rule_sets: dict[tuple[str, ...], list[Rule]] = {}
    for filename, extensions in RULE_FILE_MAP.items():
        rules = load_rules(base_dir / "rules" / filename)
        rule_sets[extensions] = rules
    return rule_sets


async def run_sast_scan(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: callable,
) -> int:
    findings_count = 0
    rule_sets = _load_rule_sets(Path(__file__).resolve().parent)

    for file_path in root_path.rglob("*"):
        if not file_path.is_file():
            continue

        ext = file_path.suffix.lower()
        matched_rules: list[Rule] = []
        for extensions, rules in rule_sets.items():
            if ext in extensions:
                matched_rules = rules
                break

        if matched_rules:
            try:
                text = file_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                text = ""

            for line_number, rule, snippet in scan_text_for_rules(text, matched_rules):
                finding = build_finding(
                    scan_id=scan_id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,  # type: ignore[arg-type]
                    module="SAST",
                    cwe_id=rule.cwe,
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=snippet,
                    evidence=f"Rule {rule.id} matched pattern: {rule.pattern}",
                    remediation=rule.remediation,
                )
                await on_finding(finding)
                findings_count += 1

        if ext == ".py":
            for issue in analyze_python_file(file_path):
                finding = build_finding(
                    scan_id=scan_id,
                    title="Tainted input reaches dangerous sink",
                    description="Data from untrusted source appears to flow into a dangerous function.",
                    severity="HIGH",
                    module="SAST",
                    cwe_id="CWE-20",
                    file_path=str(file_path),
                    line_number=issue.sink_line,
                    code_snippet=issue.code_snippet,
                    evidence=f"Source line {issue.source_line} flows to sink {issue.sink} at line {issue.sink_line}",
                    remediation="Validate and sanitize input before passing to dangerous sinks.",
                )
                await on_finding(finding)
                findings_count += 1

        await asyncio.sleep(0)

    return findings_count
