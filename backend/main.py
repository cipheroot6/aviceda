"""VPN Analyser — FastAPI backend entry point.

Add routes in Phase 4 (plan.md §7): /ingest, /upload, /ws/stream,
/sessions, /sessions/{id}, /stats, /health.

Stub only — environment scaffolding.
"""
from fastapi import FastAPI

app = FastAPI(title="VPN Analyser Backend")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}
