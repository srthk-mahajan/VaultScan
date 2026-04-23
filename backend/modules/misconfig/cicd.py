from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding


async def scan_cicd(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: Callable[[Finding], Awaitable[None]],
) -> int:
    workflows_root = root_path / ".github" / "workflows"
    if not workflows_root.exists():
        return 0

    count = 0
    for file_path in workflows_root.rglob("*.yml"):
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue

        content = "\n".join(lines)
        has_pull_request_target = "pull_request_target" in content
        has_checkout = "actions/checkout" in content
        if has_pull_request_target and has_checkout:
            finding = build_finding(
                scan_id=scan_id,
                title="Potential pwn-request workflow pattern",
                description="pull_request_target with checkout can execute untrusted code in privileged context.",
                severity="HIGH",
                module="MISCONFIG",
                cwe_id="CWE-829",
                file_path=str(file_path),
                evidence="pull_request_target trigger with checkout usage",
                remediation="Use pull_request and minimize token permissions.",
            )
            await on_finding(finding)
            count += 1

        for line_number, line in enumerate(lines, start=1):
            if re.search(r"echo\s+\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}", line):
                finding = build_finding(
                    scan_id=scan_id,
                    title="Secret potentially printed to CI logs",
                    description="Workflow echoes secret into logs.",
                    severity="HIGH",
                    module="MISCONFIG",
                    cwe_id="CWE-532",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=line.strip(),
                    evidence="echo of secret expression detected",
                    remediation="Remove secret output and use masked variables safely.",
                )
                await on_finding(finding)
                count += 1

            uses_match = re.search(r"uses:\s*([^\s]+)", line)
            if uses_match:
                action_ref = uses_match.group(1)
                if "@" in action_ref:
                    _, ref = action_ref.split("@", maxsplit=1)
                    if ref in {"main", "master", "latest"} or not re.fullmatch(r"[a-f0-9]{40}", ref):
                        finding = build_finding(
                            scan_id=scan_id,
                            title="Unpinned GitHub Action reference",
                            description="Action reference is not pinned to immutable commit SHA.",
                            severity="MEDIUM",
                            module="MISCONFIG",
                            cwe_id="CWE-1104",
                            file_path=str(file_path),
                            line_number=line_number,
                            code_snippet=line.strip(),
                            evidence=f"Action ref: {action_ref}",
                            remediation="Pin actions to full commit SHA.",
                        )
                        await on_finding(finding)
                        count += 1

            if "GITHUB_TOKEN" in line and "write" in line.lower():
                finding = build_finding(
                    scan_id=scan_id,
                    title="Potential overly broad GITHUB_TOKEN permissions",
                    description="Workflow appears to grant write permissions to GITHUB_TOKEN.",
                    severity="MEDIUM",
                    module="MISCONFIG",
                    cwe_id="CWE-732",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=line.strip(),
                    evidence="write permission reference found",
                    remediation="Use least privilege token permissions.",
                )
                await on_finding(finding)
                count += 1

        await asyncio.sleep(0)

    return count
