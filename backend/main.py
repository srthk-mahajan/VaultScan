from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes.findings import router as findings_router
from api.routes.report import router as report_router
from api.routes.scan import router as scan_router
from api.websocket import router as websocket_router
from core.config import APP_VERSION, configure_logging

configure_logging()

app = FastAPI(title="VaultScan Core", version=APP_VERSION)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router)
app.include_router(findings_router)
app.include_router(report_router)
app.include_router(websocket_router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": APP_VERSION}


@app.get("/ready")
async def ready() -> dict[str, list[str] | str]:
    return {
        "status": "ready",
        "modules": ["SAST", "SECRETS", "SCA", "MISCONFIG", "REPORTING", "WEBSOCKET"],
    }
