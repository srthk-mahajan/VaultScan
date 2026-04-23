from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ModuleName = Literal["SAST", "SECRETS", "SCA", "MISCONFIG", "HARDENING"]


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    scan_id: str
    title: str
    description: str
    severity: Severity
    module: ModuleName
    cwe_id: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    code_snippet: str | None = None
    evidence: str
    remediation: str
    created_at: datetime
    entropy_score: float | None = None
    fixed_version: str | None = None
