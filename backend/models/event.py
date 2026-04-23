from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


EventType = Literal[
    "module_started",
    "module_complete",
    "finding_discovered",
    "scan_complete",
    "warning",
    "error",
]


class WebSocketEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: EventType
    timestamp: datetime
    scan_id: str
    data: dict[str, str | int | float | bool | None]
