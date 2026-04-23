from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Iterable

from models import Finding, ScanSession


class InMemoryState:
    def __init__(self) -> None:
        self._scan_lock = asyncio.Lock()
        self._finding_lock = asyncio.Lock()
        self._scans: dict[str, ScanSession] = {}
        self._findings: dict[str, list[Finding]] = defaultdict(list)

    async def upsert_scan(self, scan: ScanSession) -> None:
        async with self._scan_lock:
            self._scans[scan.id] = scan

    async def get_scan(self, scan_id: str) -> ScanSession | None:
        async with self._scan_lock:
            return self._scans.get(scan_id)

    async def list_scans(self) -> list[ScanSession]:
        async with self._scan_lock:
            return sorted(self._scans.values(), key=lambda s: s.started_at, reverse=True)

    async def add_finding(self, finding: Finding) -> None:
        async with self._finding_lock:
            self._findings[finding.scan_id].append(finding)

        async with self._scan_lock:
            scan = self._scans.get(finding.scan_id)
            if scan is None:
                return
            scan.total_findings += 1
            if finding.severity == "CRITICAL":
                scan.critical_count += 1
            if finding.severity == "HIGH":
                scan.high_count += 1

    async def add_findings(self, findings: Iterable[Finding]) -> None:
        for finding in findings:
            await self.add_finding(finding)

    async def get_findings(self, scan_id: str) -> list[Finding]:
        async with self._finding_lock:
            return list(self._findings.get(scan_id, []))

    async def mark_scan_complete(self, scan_id: str, status: str = "complete") -> None:
        async with self._scan_lock:
            scan = self._scans.get(scan_id)
            if scan is None:
                return
            scan.status = status  # type: ignore[assignment]
            scan.completed_at = datetime.now(timezone.utc)


state = InMemoryState()
