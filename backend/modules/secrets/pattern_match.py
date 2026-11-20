from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding

SECRET_PATTERNS: dict[str, str] = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"ghp_[a-zA-Z0-9]{36}",
    "JWT Token": r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
    "Private Key": r"-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Stripe Secret": r"sk_(live|test)_[0-9a-zA-Z]{24}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
    "Generic Password": r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*=\s*['\"]?[^\s'\"]{8,}['\"]?",
}


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def match_secret_line(line: str) -> list[tuple[str, str]]:
    matches: list[tuple[str, str]] = []
    for secret_type, pattern in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, line):
            matches.append((secret_type, match.group(0)))
    return matches


async def scan_secret_patterns(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: Callable[[Finding], Awaitable[None]],
) -> int:
    count = 0
    for file_path in root_path.rglob("*"):
        if not file_path.is_file() or ".git" in file_path.parts:
            continue
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue

        for line_number, line in enumerate(lines, start=1):
            for secret_type, secret_value in match_secret_line(line):
                severity = "HIGH" if secret_type != "Generic Password" else "MEDIUM"
                finding = build_finding(
                    scan_id=scan_id,
                    title=f"{secret_type} detected",
                    description="Potential secret material found in source code.",
                    severity=severity,  # type: ignore[arg-type]
                    module="SECRETS",
                    cwe_id="CWE-798",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=line.strip(),
                    evidence=f"Matched {secret_type}: {mask_secret(secret_value)}",
                    remediation="Rotate exposed credentials and store secrets in secure secret manager.",
                )
                await on_finding(finding)
                count += 1

        await asyncio.sleep(0)

    return count
