from __future__ import annotations

from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding


def _looks_placeholder(value: str) -> bool:
    lowered = value.lower()
    placeholders = ("changeme", "example", "placeholder", "your_", "<", ">")
    return any(token in lowered for token in placeholders)


async def scan_dotenv(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: Callable[[Finding], Awaitable[None]],
) -> int:
    count = 0
    env_file = root_path / ".env"
    example_file = root_path / ".env.example"
    gitignore_file = root_path / ".gitignore"

    if env_file.exists():
        finding = build_finding(
            scan_id=scan_id,
            title=".env file committed in repository",
            description="Repository contains .env file which may include sensitive secrets.",
            severity="HIGH",
            module="MISCONFIG",
            cwe_id="CWE-200",
            file_path=str(env_file),
            evidence="Detected .env file in scan target",
            remediation="Remove .env from repository and rotate exposed credentials.",
        )
        await on_finding(finding)
        count += 1

    if example_file.exists():
        for line_number, raw_line in enumerate(example_file.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            _, value = line.split("=", maxsplit=1)
            value = value.strip().strip('"').strip("'")
            if value and not _looks_placeholder(value):
                finding = build_finding(
                    scan_id=scan_id,
                    title=".env.example may contain real secret value",
                    description="Template file appears to include a non-placeholder value.",
                    severity="MEDIUM",
                    module="MISCONFIG",
                    cwe_id="CWE-798",
                    file_path=str(example_file),
                    line_number=line_number,
                    code_snippet=raw_line,
                    evidence="Non-placeholder .env.example value detected",
                    remediation="Replace sample with placeholder values only.",
                )
                await on_finding(finding)
                count += 1

    if not gitignore_file.exists():
        finding = build_finding(
            scan_id=scan_id,
            title=".gitignore missing .env entry",
            description=".gitignore file is missing, so .env is not protected from version control.",
            severity="LOW",
            module="MISCONFIG",
            cwe_id="CWE-200",
            file_path=str(root_path / ".gitignore"),
            evidence=".gitignore file not found",
            remediation="Create .gitignore and include .env.",
        )
        await on_finding(finding)
        count += 1
    else:
        gitignore = gitignore_file.read_text(encoding="utf-8")
        if ".env" not in gitignore:
            finding = build_finding(
                scan_id=scan_id,
                title=".gitignore missing .env entry",
                description=".env is not excluded from version control.",
                severity="LOW",
                module="MISCONFIG",
                cwe_id="CWE-200",
                file_path=str(gitignore_file),
                evidence="No .env entry in .gitignore",
                remediation="Add .env to .gitignore.",
            )
            await on_finding(finding)
            count += 1

    return count
