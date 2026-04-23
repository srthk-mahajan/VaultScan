from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from models import Finding, ModuleName, Severity


def build_finding(
    *,
    scan_id: str,
    title: str,
    description: str,
    severity: Severity,
    module: ModuleName,
    evidence: str,
    remediation: str,
    cwe_id: str | None = None,
    file_path: str | None = None,
    line_number: int | None = None,
    code_snippet: str | None = None,
    entropy_score: float | None = None,
    fixed_version: str | None = None,
) -> Finding:
    return Finding(
        id=str(uuid4()),
        scan_id=scan_id,
        title=title,
        description=description,
        severity=severity,
        module=module,
        cwe_id=cwe_id,
        file_path=file_path,
        line_number=line_number,
        code_snippet=code_snippet,
        evidence=evidence,
        remediation=remediation,
        created_at=datetime.now(timezone.utc),
        entropy_score=entropy_score,
        fixed_version=fixed_version,
    )
