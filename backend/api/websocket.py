from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from models import WebSocketEvent

router = APIRouter()


class WebSocketManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._event_history: dict[str, list[dict[str, object]]] = defaultdict(list)
        self._lock = asyncio.Lock()

    async def connect(self, scan_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[scan_id].add(websocket)
            history = list(self._event_history.get(scan_id, []))

        for event in history:
            await websocket.send_json(event)

    async def disconnect(self, scan_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            if scan_id in self._connections:
                self._connections[scan_id].discard(websocket)
                if not self._connections[scan_id]:
                    del self._connections[scan_id]

    async def emit(self, scan_id: str, event: WebSocketEvent) -> None:
        payload = event.model_dump(mode="json")
        async with self._lock:
            sockets = list(self._connections.get(scan_id, set()))
            self._event_history[scan_id].append(payload)
            if len(self._event_history[scan_id]) > 1000:
                self._event_history[scan_id] = self._event_history[scan_id][-1000:]
        stale: list[WebSocket] = []
        for ws in sockets:
            try:
                await ws.send_json(payload)
            except RuntimeError:
                stale.append(ws)
        for ws in stale:
            await self.disconnect(scan_id, ws)


manager = WebSocketManager()


@router.websocket("/ws/{scan_id}")
async def scan_ws(websocket: WebSocket, scan_id: str) -> None:
    await manager.connect(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(scan_id, websocket)


async def emit_event(
    scan_id: str,
    event_type: str,
    data: dict[str, str | int | float | bool | None],
) -> None:
    event = WebSocketEvent(
        type=event_type,  # type: ignore[arg-type]
        timestamp=datetime.now(timezone.utc),
        scan_id=scan_id,
        data=data,
    )
    await manager.emit(scan_id, event)
