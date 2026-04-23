from __future__ import annotations

import logging
import os
from pathlib import Path

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
SCAN_TARGET_DIR = Path(os.environ.get("SCAN_TARGET_DIR", "/scan_target")).resolve()
REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/app/reports")).resolve()
MAX_SCAN_CONCURRENT = int(os.environ.get("MAX_SCAN_CONCURRENT", "3"))
APP_VERSION = "1.0.0"


def configure_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, LOG_LEVEL, logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    SCAN_TARGET_DIR.mkdir(parents=True, exist_ok=True)
