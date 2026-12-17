"""Top-level API router aggregator."""

from fastapi import APIRouter

from app.api.routes import actions, auth, context, events, findings, health, ingest, rag, register, reports, simulator, triage, webhooks

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(events.router)
api_router.include_router(rag.router)
api_router.include_router(context.router)
api_router.include_router(ingest.router)
api_router.include_router(webhooks.router)
api_router.include_router(findings.router)
api_router.include_router(triage.router)
api_router.include_router(register.router)
api_router.include_router(reports.router)
api_router.include_router(actions.router)
api_router.include_router(simulator.router)
