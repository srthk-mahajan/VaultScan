from __future__ import annotations

import asyncio
import math
import re
from pathlib import Path
from typing import Awaitable, Callable

from models import Finding
from modules.common import build_finding

STRING_ASSIGNMENT_RE = re.compile(r"\b\w+\s*=\s*['\"]([^'\"]{12,})['\"]")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for char in value:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(value)
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def is_low_signal(value: str) -> bool:
    lowered = value.lower()
    if len(set(value)) <= 3:
        return True
    dictionary_words = ("password", "secret", "welcome", "changeme", "example")
    return any(word in lowered for word in dictionary_words)


async def scan_entropy(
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
            for match in STRING_ASSIGNMENT_RE.finditer(line):
                value = match.group(1)
                entropy = shannon_entropy(value)
                if entropy <= 4.5 or is_low_signal(value):
                    continue
                finding = build_finding(
                    scan_id=scan_id,
                    title="High-entropy string detected",
                    description="String assignment resembles encoded secret material.",
                    severity="MEDIUM",
                    module="SECRETS",
                    cwe_id="CWE-798",
                    file_path=str(file_path),
                    line_number=line_number,
                    code_snippet=line.strip(),
                    evidence=f"Entropy score={entropy:.2f}; value={value[:4]}...{value[-4:]}",
                    remediation="Review if this value is a secret; move it to managed secrets storage.",
                    entropy_score=entropy,
                )
                await on_finding(finding)
                count += 1

        await asyncio.sleep(0)

    return count
