from __future__ import annotations

from fastapi import APIRouter, HTTPException

from core.state import state
from models import Finding

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("/{scan_id}", response_model=list[Finding])
async def get_findings(scan_id: str) -> list[Finding]:
    scan = await state.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return await state.get_findings(scan_id)
