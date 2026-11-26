"""VPN Analyser — FastAPI backend entry point.

Consumes the Rust ``vpn_parser`` PyO3 extension directly (no Unix sockets).
Routes (plan_rust.md §4.9): /upload, /capture/start, /capture/stop,
/ws/stream, /sessions, /sessions/{id}, /flows, /flows/{id}, /stats, /health.
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


import asyncio
import shutil
import tempfile
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect, Request, Depends
from fastapi.responses import Response, HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import os
import time
from collections import defaultdict

_rate_limits: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX_REQUESTS = 30  # per window

async def _check_rate_limit(request: Request) -> None:
    """Simple in-memory rate limiter."""
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    _rate_limits[client_ip] = [t for t in _rate_limits[client_ip] if now - t < RATE_LIMIT_WINDOW]
    if len(_rate_limits[client_ip]) >= RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    _rate_limits[client_ip].append(now)

import ws
import report
from aggregator import aggregate
from db import sessions as db
from ml import infer
from rules import engine as rules_engine
from rules import threat_matrix
from rules import metadata_exposure

try:
    import vpn_parser
except ImportError:  # pragma: no cover - crate built in parallel by another agent
    vpn_parser = None  # type: ignore[assignment]

# Capture pipeline: Rust thread callbacks only enqueue into this queue; a worker
# task on the event loop drains it and runs the processing pipeline.
_capture_queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
_capture_task: asyncio.Task[None] | None = None
_capture_active = False


class CaptureStartRequest(BaseModel):
    interface: str
    on_session: str | None = None  # optional callback route (reserved)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _capture_task, _capture_active
    await db.init_db()
    _capture_task = asyncio.create_task(_capture_worker())

    if vpn_parser is not None:
        loop = asyncio.get_running_loop()
        def on_session(session_obj: Any) -> None:
            loop.call_soon_threadsafe(_capture_queue.put_nowait, ("session", session_obj))
        def on_flow(flow_obj: Any) -> None:
            loop.call_soon_threadsafe(_capture_queue.put_nowait, ("flow", flow_obj))
        try:
            await asyncio.to_thread(vpn_parser.start_live_capture, "br-vpn", on_session, on_flow)
            _capture_active = True
            logger.info("Capture started on br-vpn automatically")
        except Exception as e:
            logger.error(f"Failed to auto-start capture on br-vpn: {e}")

    try:
        yield
    finally:
        if _capture_task is not None:
            _capture_task.cancel()
        await db.close_db()


app = FastAPI(title="Aviceda Intelligence Backend", lifespan=lifespan, docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception(f"Unhandled error on {request.method} {request.url}")
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"},
    )


# ---------------------------------------------------------------------------
# Processing pipeline
# ---------------------------------------------------------------------------
async def process_session(session_obj: Any) -> dict[str, Any]:
    """Run rules -> aggregator -> store -> broadcast for one IKE session."""
    session = session_obj.to_dict() if hasattr(session_obj, "to_dict") else dict(session_obj)

    rule_result = await asyncio.to_thread(rules_engine.evaluate, session)
    session["rule_hits"] = rule_result["rule_hits"]
    session["rule_score"] = rule_result["rule_score"]
    session["max_severity"] = rule_result["max_severity"]

    model_a = await asyncio.to_thread(infer.infer_a, session)
    session["ike_anomaly"] = model_a["anomaly_score"]
    model_a_conf = model_a["confidence"]

    # Model B runs on flows; use a neutral placeholder confidence at session level.
    model_b_conf = 0.5

    risk = aggregate(
        rule_score=session["rule_score"],
        ike_anomaly=session["ike_anomaly"],
        traffic_type=session.get("traffic_type"),
        model_a_confidence=model_a_conf,
        model_b_confidence=model_b_conf,
    )
    session["risk_score"] = risk.risk_score
    session["verdict"] = risk.verdict
    session["ai_confidence"] = risk.ai_confidence
    session["esp_penalty"] = risk.esp_penalty
    session["rule_hit_count"] = len(rule_result["rule_hits"])
    session["top_alert"] = (
        rule_result["rule_hits"][0]["description"] if rule_result["rule_hits"] else None
    )

    await db.insert_session(session)
    await db.insert_rule_hits(session["session_id"], rule_result["rule_hits"])
    await db.insert_ml_result(
        session_id=session["session_id"],
        flow_id=None,
        model="A",
        score=model_a["anomaly_score"],
        confidence=model_a_conf,
        label=model_a["label"],
    )
    await ws.broadcast_session_update(session)
    return session


async def process_flow(flow_obj: Any) -> dict[str, Any]:
    """Run Model B & C -> store -> update session risk -> broadcast for one ESP flow."""
    flow = flow_obj.to_dict() if hasattr(flow_obj, "to_dict") else dict(flow_obj)

    model_b = await asyncio.to_thread(infer.infer_b, flow)
    flow["traffic_type"] = model_b["traffic_type"]
    flow["confidence"] = model_b["confidence"]
    flow["distribution"] = model_b["distribution"]

    model_c = await asyncio.to_thread(infer.infer_c, flow)
    flow["cipher_mode"] = model_c.get("likely_cipher_mode", "Unknown")
    flow["cipher_confidence"] = model_c.get("confidence", 0.0)

    await db.insert_flow(flow)
    await db.insert_ml_result(
        session_id=None,
        flow_id=flow["flow_id"],
        model="B",
        score=None,
        confidence=model_b["confidence"],
        label=model_b["traffic_type"],
        detail=model_b["distribution"],
    )
    await db.insert_ml_result(
        session_id=None,
        flow_id=flow["flow_id"],
        model="C",
        score=None,
        confidence=model_c.get("confidence", 0.0),
        label=model_c.get("likely_cipher_mode", "Unknown"),
        detail=None,
    )

    # Link back to Session and update Risk
    session = await db.get_latest_session_by_ips(flow["src_ip"], flow["dst_ip"])
    if session:
        # Fetch Model A confidence to properly calculate ai_confidence
        model_a_result = await db.get_ml_result(session["session_id"], "A")
        model_a_conf = model_a_result["confidence"] if model_a_result and model_a_result["confidence"] else 0.5
        
        # Re-aggregate risk
        risk = aggregate(
            rule_score=session.get("rule_score", 0.0),
            ike_anomaly=session.get("ike_anomaly", 0.0),
            traffic_type=flow["traffic_type"],
            model_a_confidence=model_a_conf,
            model_b_confidence=flow["confidence"],
        )
        
        await db.update_session_risk(
            session_id=session["session_id"],
            risk_score=risk.risk_score,
            verdict=risk.verdict,
            ai_confidence=risk.ai_confidence,
            esp_penalty=risk.esp_penalty,
            traffic_type=flow["traffic_type"],
            traffic_confidence=flow["confidence"]
        )
        
        # Broadcast updated session
        updated_session = dict(session)
        updated_session.update({
            "risk_score": risk.risk_score,
            "verdict": risk.verdict,
            "ai_confidence": risk.ai_confidence,
            "esp_penalty": risk.esp_penalty,
            "traffic_type": flow["traffic_type"],
            "traffic_confidence": flow["confidence"],
        })
        await ws.broadcast_session_update(updated_session)

    await ws.broadcast_flow_update(flow)
    return flow


async def _capture_worker() -> None:
    """Drain the capture queue and run the processing pipeline."""
    while True:
        kind, payload = await _capture_queue.get()
        try:
            if kind == "session":
                await process_session(payload)
            elif kind == "flow":
                await process_flow(payload)
        except Exception as e:
            # Ingestion must never crash the worker; log and continue.
            try:
                identifier = payload.session_id if kind == "session" else payload.flow_id
            except AttributeError:
                identifier = str(payload)
            logger.exception(f"Error processing capture event (kind={kind}, id={identifier}): {e}")
        finally:
            _capture_queue.task_done()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.post("/upload")
async def upload_pcap(request: Request, file: UploadFile = File(...), _: None = Depends(_check_rate_limit)) -> dict[str, Any]:
    """Upload a .pcap, parse it via vpn_parser, and process all sessions/flows."""
    if vpn_parser is None:
        raise HTTPException(status_code=503, detail="vpn_parser extension not available")

    # Enforce maximum upload size (e.g., 50MB) to prevent memory/disk exhaustion DoS
    MAX_SIZE = 50 * 1024 * 1024
    
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        copied = 0
        while chunk := file.file.read(8192):
            copied += len(chunk)
            if copied > MAX_SIZE:
                tmp.close()
                import os
                os.unlink(tmp.name)
                raise HTTPException(status_code=413, detail="File too large. Maximum size is 50MB.")
            tmp.write(chunk)
        path = tmp.name

    # parse_pcap is synchronous Rust — MUST run in a thread to avoid blocking
    # the event loop.
    try:
        sessions, flows = await asyncio.to_thread(vpn_parser.parse_pcap, path)
    except Exception as e:
        logger.exception(f"Failed to parse pcap file {path}: {e}")
        raise HTTPException(status_code=400, detail=f"Failed to parse pcap file: {e}")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    try:
        processed_sessions = [await process_session(s) for s in sessions]
        processed_flows = [await process_flow(f) for f in flows]
    except Exception as e:
        logger.exception(f"Failed to process pcap records: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to process records: {e}")
        
    return {
        "sessions": len(processed_sessions), 
        "flows": len(processed_flows),
        "session_ids": [s["session_id"] for s in processed_sessions]
    }


@app.post("/capture/start")
async def capture_start(req: CaptureStartRequest, request: Request = None, _: None = Depends(_check_rate_limit)) -> dict[str, Any]:
    """Start live capture on an interface; callbacks enqueue into the pipeline."""
    global _capture_active
    if vpn_parser is None:
        raise HTTPException(status_code=503, detail="vpn_parser extension not available")
    if _capture_active:
        raise HTTPException(status_code=409, detail="capture already running")

    loop = asyncio.get_running_loop()

    def on_session(session_obj: Any) -> None:
        loop.call_soon_threadsafe(_capture_queue.put_nowait, ("session", session_obj))

    def on_flow(flow_obj: Any) -> None:
        loop.call_soon_threadsafe(_capture_queue.put_nowait, ("flow", flow_obj))

    try:
        await asyncio.to_thread(
            vpn_parser.start_live_capture,
            interface=req.interface,
            on_session=on_session,
            on_flow=on_flow,
        )
        _capture_active = True
        logger.info(f"Live capture started on interface {req.interface}")
        return {"status": "started", "interface": req.interface}
    except Exception as e:
        logger.exception(f"Failed to start live capture on {req.interface}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to start capture: {e}")


@app.post("/capture/stop")
async def capture_stop(_: None = Depends(_check_rate_limit)) -> dict[str, Any]:
    """Stop the live capture."""
    global _capture_active
    if vpn_parser is None:
        raise HTTPException(status_code=503, detail="vpn_parser extension not available")
    try:
        await asyncio.to_thread(vpn_parser.stop_capture)
        _capture_active = False
        logger.info("Live capture stopped")
        return {"status": "stopped"}
    except Exception as e:
        logger.exception(f"Failed to stop live capture: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to stop capture: {e}")


@app.websocket("/ws/stream")
async def ws_stream(websocket: WebSocket) -> None:
    """Real-time event stream to the dashboard."""
    await ws.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws.disconnect(websocket)


@app.get("/sessions")
async def list_sessions(limit: int = 100, offset: int = 0) -> dict[str, Any]:
    rows = await db.list_sessions(limit=limit, offset=offset)
    return {"items": rows, "count": len(rows)}


@app.get("/sessions/{session_id}")
async def get_session(session_id: str) -> dict[str, Any]:
    row = await db.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return row


@app.get("/flows")
async def list_flows(limit: int = 100, offset: int = 0) -> dict[str, Any]:
    rows = await db.list_flows(limit=limit, offset=offset)
    return {"items": rows, "count": len(rows)}


@app.get("/flows/{flow_id}")
async def get_flow(flow_id: str) -> dict[str, Any]:
    row = await db.get_flow(flow_id)
    if row is None:
        raise HTTPException(status_code=404, detail="flow not found")
    return row


@app.get("/stats")
async def stats() -> dict[str, Any]:
    return await db.get_stats()


class BatchStatsRequest(BaseModel):
    session_ids: list[str]


@app.post("/stats/batch")
async def stats_batch(req: BatchStatsRequest, _: None = Depends(_check_rate_limit)) -> dict[str, Any]:
    return await db.get_stats_for_sessions(req.session_ids)


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok"}


@app.get("/threat-matrix")
async def get_threat_matrix() -> dict[str, Any]:
    # Fetch all rule hits across the database to build a global threat matrix
    # In a real scenario, this could be filtered by time, but for the demo we fetch a set limit
    all_hits = await db.get_recent_rule_hits(limit=5000)
    matrix = threat_matrix.build_matrix(all_hits)
    return {"matrix": matrix}


@app.get("/metadata-exposure")
async def get_metadata_exposure() -> dict[str, Any]:
    # Evaluate metadata exposure on the most recent sessions
    sessions = await db.list_sessions(limit=100)
    exposures = []
    for s in sessions:
        exp = metadata_exposure.analyze_exposure(s)
        if exp["total_leaks"] > 0:
            exposures.append({"session_id": s["session_id"], "exposure": exp})
    return {"exposures": exposures}


@app.get("/report/batch/pdf")
async def get_batch_report_pdf():
    sessions = await db.list_sessions(limit=50)
    if not sessions:
        raise HTTPException(status_code=404, detail="no sessions found for batch report")
    pdf_bytes = await asyncio.to_thread(report.generate_batch_pdf, sessions)
    return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=batch_report.pdf"})


@app.get("/report/{session_id}/pdf")
async def get_executive_report_pdf(session_id: str):
    row = await db.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    pdf_bytes = await asyncio.to_thread(report.generate_executive_pdf, row)
    return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=executive_{session_id}.pdf"})


@app.get("/report/{session_id}/technical/pdf")
async def get_technical_report_pdf(session_id: str):
    row = await db.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    pdf_bytes = await asyncio.to_thread(report.generate_technical_pdf, row)
    return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=technical_{session_id}.pdf"})


@app.get("/report/{session_id}/html")
async def get_report_html(session_id: str):
    row = await db.get_session(session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    html_content = await asyncio.to_thread(report.generate_html_report, row)
    return HTMLResponse(content=html_content)
