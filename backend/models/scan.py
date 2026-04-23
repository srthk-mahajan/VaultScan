from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .finding import ModuleName


ScanStatus = Literal["pending", "running", "complete", "error"]


class ScanSession(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    status: ScanStatus
    codebase_path: str
    modules_enabled: list[ModuleName]
    started_at: datetime
    completed_at: datetime | None = None
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0


class ScanStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    codebase_path: str = Field(min_length=1)
    modules_enabled: list[ModuleName] = Field(default_factory=lambda: ["SAST", "SECRETS", "SCA", "MISCONFIG"])
