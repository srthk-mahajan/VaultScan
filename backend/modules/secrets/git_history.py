from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding
from modules.secrets.entropy import is_low_signal, shannon_entropy
from modules.secrets.pattern_match import match_secret_line

DIFF_FILE_RE = re.compile(r"\+\+\+ b/(.+)")


async def scan_git_history(
    *,
    root_path: Path,
    scan_id: str,
    on_finding: Callable[[Finding], Awaitable[None]],
    on_warning: Callable[[str], Awaitable[None]],
) -> int:
    git_dir = root_path / ".git"
    if not git_dir.exists():
        await on_warning("No .git directory found — git history scan skipped")
        return 0

    process = await asyncio.create_subprocess_exec(
        "git",
        "-C",
        str(root_path),
        "log",
        "-p",
        "--pretty=format:__COMMIT__%H|%an|%ad",
        "--date=iso",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        await on_warning(f"git history scan failed: {stderr.decode('utf-8', errors='ignore').strip()}")
        return 0

    text = stdout.decode("utf-8", errors="ignore")
    current_commit = ""
    current_author = ""
    current_date = ""
    current_file = ""
    count = 0

    for line in text.splitlines():
        if line.startswith("__COMMIT__"):
            parts = line.replace("__COMMIT__", "", 1).split("|", maxsplit=2)
            current_commit = parts[0] if len(parts) > 0 else ""
            current_author = parts[1] if len(parts) > 1 else ""
            current_date = parts[2] if len(parts) > 2 else ""
            continue

        file_match = DIFF_FILE_RE.match(line)
        if file_match:
            current_file = file_match.group(1)
            continue

        if not line.startswith("+") or line.startswith("+++"):
            continue

        added_line = line[1:]
        for secret_type, secret_value in match_secret_line(added_line):
            finding = build_finding(
                scan_id=scan_id,
                title=f"Historical secret found: {secret_type}",
                description="Secret was introduced in git history and may remain recoverable.",
                severity="HIGH",
                module="SECRETS",
                cwe_id="CWE-798",
                file_path=current_file,
                code_snippet=added_line.strip(),
                evidence=f"commit={current_commit} author={current_author} date={current_date} value={secret_value[:4]}...",
                remediation="Rotate the credential and rewrite history if required.",
            )
            await on_finding(finding)
            count += 1

        token_matches = re.findall(r"['\"]([^'\"]{12,})['\"]", added_line)
        for token in token_matches:
            entropy = shannon_entropy(token)
            if entropy > 4.5 and not is_low_signal(token):
                finding = build_finding(
                    scan_id=scan_id,
                    title="Historical high-entropy secret candidate",
                    description="High-entropy token found in git diff history.",
                    severity="MEDIUM",
                    module="SECRETS",
                    cwe_id="CWE-200",
                    file_path=current_file,
                    code_snippet=added_line.strip(),
                    evidence=f"commit={current_commit} entropy={entropy:.2f} author={current_author}",
                    remediation="Review commit and rotate if token is valid.",
                    entropy_score=entropy,
                )
                await on_finding(finding)
                count += 1

    return count
