from __future__ import annotations

import asyncio
import re
from typing import Awaitable, Callable

import httpx

from models import Finding
from modules.common import build_finding
from modules.sca.dep_parser import Dependency

ECOSYSTEM_MAP: dict[str, str] = {
    "pip": "PyPI",
    "npm": "npm",
    "gem": "RubyGems",
    "maven": "Maven",
    "go": "Go",
    "cargo": "crates.io",
}


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def parse_cvss_score(vuln: dict[str, object]) -> float:
    severity_entries = vuln.get("severity", [])
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            score_value = entry.get("score")
            if isinstance(score_value, str):
                match = re.search(r"([0-9]+\.?[0-9]*)", score_value)
                if match:
                    return float(match.group(1))

    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        severity = db_specific.get("severity")
        if isinstance(severity, str):
            mapping = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}
            return mapping.get(severity.upper(), 0.0)

    return 0.0


def extract_fixed_version(vuln: dict[str, object]) -> str | None:
    affected = vuln.get("affected", [])
    if not isinstance(affected, list):
        return None
    for item in affected:
        if not isinstance(item, dict):
            continue
        ranges = item.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for range_item in ranges:
            if not isinstance(range_item, dict):
                continue
            events = range_item.get("events", [])
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and "fixed" in event:
                    fixed = event.get("fixed")
                    if isinstance(fixed, str):
                        return fixed
    return None


async def lookup_vulnerabilities(
    *,
    scan_id: str,
    dependencies: list[Dependency],
    on_finding: Callable[[Finding], Awaitable[None]],
    on_warning: Callable[[str], Awaitable[None]],
) -> int:
    if not dependencies:
        await on_warning("No dependencies discovered for SCA module")
        return 0

    count = 0
    timeout = httpx.Timeout(10.0)
    semaphore = asyncio.Semaphore(10)

    async with httpx.AsyncClient(timeout=timeout) as client:
        async def process(dep: Dependency) -> int:
            ecosystem = ECOSYSTEM_MAP.get(dep.ecosystem)
            if ecosystem is None or not dep.version:
                return 0

            body = {
                "package": {"name": dep.name, "ecosystem": ecosystem},
                "version": dep.version,
            }

            async with semaphore:
                try:
                    response = await client.post("https://api.osv.dev/v1/query", json=body)
                    response.raise_for_status()
                except Exception as exc:  # noqa: BLE001
                    await on_warning(f"OSV lookup failed for {dep.name}: {exc}")
                    return 0

            payload = response.json()
            vulns = payload.get("vulns", [])
            if not isinstance(vulns, list):
                return 0

            local_count = 0
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id", "UNKNOWN"))
                score = parse_cvss_score(vuln)
                severity = severity_from_score(score)
                fixed_version = extract_fixed_version(vuln)

                aliases = vuln.get("aliases", [])
                alias_text = ", ".join([str(alias) for alias in aliases]) if isinstance(aliases, list) else ""

                finding = build_finding(
                    scan_id=scan_id,
                    title=f"{dep.name} {dep.version} — {vuln_id}",
                    description="Dependency version is associated with known vulnerabilities.",
                    severity=severity,  # type: ignore[arg-type]
                    module="SCA",
                    cwe_id="CWE-1104",
                    file_path=dep.manifest_path,
                    evidence=f"aliases={alias_text or 'n/a'}; score={score:.1f}",
                    remediation=f"Upgrade to {fixed_version}" if fixed_version else "Upgrade to a non-vulnerable version",
                    fixed_version=fixed_version,
                )
                await on_finding(finding)
                local_count += 1
            return local_count

        results = await asyncio.gather(*(process(dep) for dep in dependencies))
        count = sum(results)

    return count
