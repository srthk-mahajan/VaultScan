from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Awaitable, Callable

from api.websocket import emit_event
from core.config import MAX_SCAN_CONCURRENT
from core.state import state
from models import Finding, ModuleName
from modules.misconfig.cicd import scan_cicd
from modules.misconfig.dockerfile import scan_dockerfiles
from modules.misconfig.dotenv import scan_dotenv
from modules.sast.engine import run_sast_scan
from modules.sca.dep_parser import parse_dependencies
from modules.sca.vuln_lookup import lookup_vulnerabilities
from modules.secrets.entropy import scan_entropy
from modules.secrets.git_history import scan_git_history
from modules.secrets.pattern_match import scan_secret_patterns

FindingCallback = Callable[[Finding], Awaitable[None]]
WarningCallback = Callable[[str], Awaitable[None]]


class ScanOrchestrator:
    def __init__(self, *, scan_id: str, root_path: Path, modules: list[ModuleName]) -> None:
        self.scan_id = scan_id
        self.root_path = root_path
        self.modules = modules
        self.semaphore = asyncio.Semaphore(MAX_SCAN_CONCURRENT)

    async def run(self) -> None:
        tasks = [asyncio.create_task(self._run_module(module_name)) for module_name in self.modules]
        await asyncio.gather(*tasks)

    async def _run_module(self, module_name: ModuleName) -> None:
        async with self.semaphore:
            await emit_event(self.scan_id, "module_started", {"module": module_name})
            count = 0
            if module_name == "SAST":
                count = await run_sast_scan(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )
            elif module_name == "SECRETS":
                count += await scan_secret_patterns(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )
                count += await scan_entropy(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )
                count += await scan_git_history(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                    on_warning=self._publish_warning,
                )
            elif module_name == "SCA":
                dependencies = parse_dependencies(self.root_path)
                count = await lookup_vulnerabilities(
                    scan_id=self.scan_id,
                    dependencies=dependencies,
                    on_finding=self._publish_finding,
                    on_warning=self._publish_warning,
                )
            elif module_name == "MISCONFIG":
                count += await scan_dockerfiles(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )
                count += await scan_cicd(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )
                count += await scan_dotenv(
                    root_path=self.root_path,
                    scan_id=self.scan_id,
                    on_finding=self._publish_finding,
                )

            await emit_event(
                self.scan_id,
                "module_complete",
                {"module": module_name, "findings": count},
            )

    async def _publish_finding(self, finding: Finding) -> None:
        await state.add_finding(finding)
        await emit_event(
            self.scan_id,
            "finding_discovered",
            {
                "finding_id": finding.id,
                "title": finding.title,
                "severity": finding.severity,
                "module": finding.module,
                "file_path": finding.file_path or "",
                "line_number": finding.line_number or 0,
                "cwe_id": finding.cwe_id or "",
            },
        )

    async def _publish_warning(self, message: str) -> None:
        await emit_event(self.scan_id, "warning", {"message": message})
