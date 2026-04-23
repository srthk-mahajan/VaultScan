from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, HTTPException

from api.websocket import emit_event
from core.config import REPORTS_DIR
from core.state import state
from models import ScanSession, ScanStartRequest
from modules.orchestrator import ScanOrchestrator
from reports.html_reporter import generate_html_report
from reports.sarif_reporter import generate_sarif_report

router = APIRouter(prefix="/scan", tags=["scan"])

ALLOWED_SCAN_ROOT = Path(os.environ.get("SCAN_TARGET_DIR", "/scan_target")).resolve()


def validate_scan_path(path: str) -> Path:
    target = Path(path)
    resolved = target.resolve() if target.is_absolute() else (ALLOWED_SCAN_ROOT / path).resolve()
    if os.path.commonpath([str(resolved), str(ALLOWED_SCAN_ROOT)]) != str(ALLOWED_SCAN_ROOT):
        raise HTTPException(status_code=400, detail="Path traversal attempt blocked")
    if not resolved.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {resolved}")
    return resolved


@router.post("/start", response_model=ScanSession)
async def start_scan(request: ScanStartRequest) -> ScanSession:
    resolved_path = validate_scan_path(request.codebase_path)
    scan_id = str(uuid4())
    scan = ScanSession(
        id=scan_id,
        status="running",
        codebase_path=str(resolved_path),
        modules_enabled=request.modules_enabled,
        started_at=datetime.now(timezone.utc),
    )
    await state.upsert_scan(scan)

    async def runner() -> None:
        orchestrator = ScanOrchestrator(scan_id=scan_id, root_path=resolved_path, modules=request.modules_enabled)
        try:
            await orchestrator.run()
            await state.mark_scan_complete(scan_id=scan_id, status="complete")
            completed_scan = await state.get_scan(scan_id)
            findings = await state.get_findings(scan_id)
            if completed_scan is not None:
                generate_html_report(completed_scan, findings, REPORTS_DIR / f"scan-{scan_id}.html")
                generate_sarif_report(completed_scan, findings, REPORTS_DIR / f"scan-{scan_id}.sarif.json")
            await emit_event(scan_id, "scan_complete", {"status": "complete"})
        except Exception as exc:  # noqa: BLE001
            await state.mark_scan_complete(scan_id=scan_id, status="error")
            await emit_event(scan_id, "error", {"message": str(exc)})

    asyncio.create_task(runner())
    return scan


@router.get("/{scan_id}", response_model=ScanSession)
async def get_scan(scan_id: str) -> ScanSession:
    scan = await state.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("", response_model=list[ScanSession])
async def list_scans() -> list[ScanSession]:
    return await state.list_scans()
