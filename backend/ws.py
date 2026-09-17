"""WebSocket broadcaster — in-memory set of connected clients.

Used by ingestion paths and /capture/start callbacks to push real-time
``session_update`` and ``flow_update`` events to the dashboard.
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


import asyncio
from typing import Any

from fastapi import WebSocket

_clients: set[WebSocket] = set()
_lock = asyncio.Lock()


async def connect(websocket: WebSocket) -> None:
    """Accept and register a WebSocket client."""
    await websocket.accept()
    async with _lock:
        _clients.add(websocket)
    logger.info(f"WebSocket client connected. Total clients: {len(_clients)}")


async def disconnect(websocket: WebSocket) -> None:
    """Unregister a WebSocket client."""
    async with _lock:
        _clients.discard(websocket)
    logger.info(f"WebSocket client disconnected. Total clients: {len(_clients)}")


async def _send(event: str, payload: dict[str, Any]) -> None:
    """Send an event to all connected clients, dropping dead connections."""
    message = {"event": event, **payload}
    dead: list[WebSocket] = []
    async with _lock:
        clients = list(_clients)
    for client in clients:
        try:
            await client.send_json(message)
        except Exception as e:
            logger.debug(f"Failed to send to client (will drop): {e}")
            dead.append(client)
    if dead:
        async with _lock:
            for client in dead:
                _clients.discard(client)
        logger.info(f"Dropped {len(dead)} dead WebSocket clients. Total clients: {len(_clients)}")
        for client in dead:
            try:
                await client.close()
            except Exception:
                pass


async def broadcast_session_update(session: dict[str, Any]) -> None:
    """Broadcast a session_update event for a processed session."""
    await _send(
        "session_update",
        {
            "session_id": session.get("session_id"),
            "risk": session.get("verdict"),
            "risk_score": session.get("risk_score"),
            "ai_confidence": session.get("ai_confidence"),
            "ike_version": session.get("ike_version"),
            "ip_version": session.get("ip_version"),
            "exchange_type": session.get("exchange_type_name"),
            "exchange_type_name": session.get("exchange_type_name"),
            "vpn_mode": session.get("vpn_mode"),
            "src_ip": session.get("src_ip"),
            "dst_ip": session.get("dst_ip"),
            "top_alert": session.get("top_alert"),
            "traffic_type": session.get("traffic_type"),
            "traffic_confidence": session.get("traffic_confidence"),
            "rule_hit_count": session.get("rule_hit_count"),
            "timestamp": session.get("timestamp"),
        },
    )


async def broadcast_flow_update(flow: dict[str, Any]) -> None:
    """Broadcast a flow_update event for a processed ESP flow."""
    await _send(
        "flow_update",
        {
            "flow_id": flow.get("flow_id"),
            "spi": flow.get("spi"),
            "src_ip": flow.get("src_ip"),
            "dst_ip": flow.get("dst_ip"),
            "traffic_type": flow.get("traffic_type"),
            "confidence": flow.get("confidence"),
            "cipher_mode": flow.get("cipher_mode"),
            "cipher_confidence": flow.get("cipher_confidence"),
            "pkt_count": flow.get("pkt_count"),
            "byte_count": flow.get("byte_count"),
            "timestamp": flow.get("timestamp"),
        },
    )
