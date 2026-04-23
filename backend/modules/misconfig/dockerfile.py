from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding


async def scan_dockerfiles(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: Callable[[Finding], Awaitable[None]],
) -> int:
    count = 0
    for file_path in root_path.rglob("Dockerfile"):
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue

        has_user = any(line.strip().upper().startswith("USER") for line in lines)
        user_root = any(re.match(r"^\s*USER\s+root\s*$", line, re.IGNORECASE) for line in lines)
        if not has_user or user_root:
            finding = build_finding(
                scan_id=scan_id,
                title="Container may run as root",
                description="Dockerfile is missing non-root USER or explicitly uses root.",
                severity="HIGH",
                module="MISCONFIG",
                cwe_id="CWE-250",
                file_path=str(file_path),
                evidence="No USER instruction found or USER root detected",
                remediation="Create least-privilege user and run container with USER <name>.",
            )
            await on_finding(finding)
            count += 1

        for line_number, line in enumerate(lines, start=1):
            stripped = line.strip()
            upper = stripped.upper()
            if upper.startswith("ENV") or upper.startswith("ARG"):
                if re.search(r"(SECRET|TOKEN|PASSWORD|KEY)", stripped, re.IGNORECASE):
                    finding = build_finding(
                        scan_id=scan_id,
                        title="Potential secret in Dockerfile build/runtime variable",
                        description="ENV/ARG appears to include sensitive value name.",
                        severity="HIGH",
                        module="MISCONFIG",
                        cwe_id="CWE-798",
                        file_path=str(file_path),
                        line_number=line_number,
                        code_snippet=stripped,
                        evidence="Sensitive variable name in Dockerfile instruction",
                        remediation="Inject secrets at runtime through secure secret store.",
                    )
                    await on_finding(finding)
                    count += 1

            if upper.startswith("FROM") and ":latest" in stripped:
                finding = build_finding(
                    scan_id=scan_id,
                    title="Base image uses latest tag",
                    description="Floating image tags reduce reproducibility and can pull risky updates.",
                    severity="MEDIUM",
                    module="MISCONFIG",
                    cwe_id="CWE-1104",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=stripped,
                    evidence="Detected :latest tag",
                    remediation="Pin image version or digest.",
                )
                await on_finding(finding)
                count += 1

            if re.match(r"^\s*COPY\s+\.\s+\.\s*$", stripped, re.IGNORECASE):
                finding = build_finding(
                    scan_id=scan_id,
                    title="Broad COPY . . instruction",
                    description="COPY . . may include unwanted files such as .env or .git.",
                    severity="MEDIUM",
                    module="MISCONFIG",
                    cwe_id="CWE-200",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=stripped,
                    evidence="COPY . . found",
                    remediation="Use explicit COPY paths and a strict .dockerignore.",
                )
                await on_finding(finding)
                count += 1

            if upper.startswith("EXPOSE"):
                port_match = re.search(r"EXPOSE\s+(\d+)", upper)
                if port_match and int(port_match.group(1)) < 1024:
                    finding = build_finding(
                        scan_id=scan_id,
                        title="Privileged port exposed",
                        description="Container exposes privileged port below 1024.",
                        severity="LOW",
                        module="MISCONFIG",
                        cwe_id="CWE-284",
                        file_path=str(file_path),
                        line_number=line_number,
                        code_snippet=stripped,
                        evidence=f"EXPOSE {port_match.group(1)}",
                        remediation="Use non-privileged ports where possible.",
                    )
                    await on_finding(finding)
                    count += 1

        if not any(line.strip().upper().startswith("HEALTHCHECK") for line in lines):
            finding = build_finding(
                scan_id=scan_id,
                title="Dockerfile missing HEALTHCHECK",
                description="No HEALTHCHECK instruction detected.",
                severity="LOW",
                module="MISCONFIG",
                cwe_id="CWE-665",
                file_path=str(file_path),
                evidence="No HEALTHCHECK found",
                remediation="Add HEALTHCHECK to improve reliability and observability.",
            )
            await on_finding(finding)
            count += 1

        await asyncio.sleep(0)

    return count
