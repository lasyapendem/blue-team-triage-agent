"""Authenticated Server-Sent Events (SSE) live stream for real-time triage updates."""

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse

from app.api.deps import get_current_user
from app.models.auth import UserAccount
from app.services.events import event_bus, format_sse_frame

router = APIRouter(prefix="/events", tags=["Real-Time Stream"])


@router.get("/stream")
async def stream_live_events(
    request: Request,
    max_events: int | None = Query(default=None, ge=1, le=500),
    current_user: UserAccount = Depends(get_current_user),
) -> StreamingResponse:
    """Stream live ingestion, triage, alerting, Break-Glass, and deploy events via SSE."""
    loop = asyncio.get_running_loop()
    sub_id, queue = event_bus.subscribe(loop)

    async def event_generator():
        sent_count = 0
        try:
            yield format_sse_frame(
                "connected",
                {
                    "status": "ok",
                    "operator": current_user.email,
                    "role": current_user.role,
                    "subscribers": event_bus.subscriber_count(),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
            )
            sent_count += 1
            if max_events is not None and sent_count >= max_events:
                return

            while True:
                if await request.is_disconnected():
                    break
                try:
                    envelope = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield format_sse_frame(envelope["event"], envelope)
                    sent_count += 1
                    if max_events is not None and sent_count >= max_events:
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_bus.unsubscribe(sub_id)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
