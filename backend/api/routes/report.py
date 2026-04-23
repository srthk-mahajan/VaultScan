from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from core.config import REPORTS_DIR
from core.state import state
from reports.html_reporter import generate_html_report
from reports.sarif_reporter import generate_sarif_report

router = APIRouter(prefix="/report", tags=["report"])


async def ensure_report_files(scan_id: str) -> tuple[Path, Path]:
    scan = await state.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = await state.get_findings(scan_id)
    html_path = REPORTS_DIR / f"scan-{scan_id}.html"
    sarif_path = REPORTS_DIR / f"scan-{scan_id}.sarif.json"

    if not html_path.exists():
        generate_html_report(scan, findings, html_path)
    if not sarif_path.exists():
        generate_sarif_report(scan, findings, sarif_path)

    return html_path, sarif_path


@router.get("/{scan_id}/html")
async def report_html(scan_id: str) -> FileResponse:
    html_path, _ = await ensure_report_files(scan_id)
    return FileResponse(path=html_path, filename=html_path.name, media_type="text/html")


@router.get("/{scan_id}/sarif")
async def report_sarif(scan_id: str) -> FileResponse:
    _, sarif_path = await ensure_report_files(scan_id)
    return FileResponse(path=sarif_path, filename=sarif_path.name, media_type="application/sarif+json")


@router.get("/{scan_id}/json")
async def report_json(scan_id: str) -> dict[str, object]:
    scan = await state.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = await state.get_findings(scan_id)
    return {
        "scan": scan.model_dump(mode="json"),
        "findings": [finding.model_dump(mode="json") for finding in findings],
    }
