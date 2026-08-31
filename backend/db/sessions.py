"""Async SQLite CRUD layer (aiosqlite) for the VPN Analyser backend.

All DB I/O is async — never use sync sqlite3 in request paths.
Schema lives in ``db/schema.sql`` (WAL mode, first line).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import aiosqlite

DB_PATH = os.environ.get("VPN_ANALYZER_DB", str(Path(__file__).resolve().parent / "vpn_analyzer.db"))
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

# JSON-encoded columns that round-trip through to_dict()/to_dict() lists.
_JSON_COLUMNS = (
    "proposals",
    "notify_payloads",
    "vendor_ids",
    "packet_deltas_ms",
    "pkt_sizes",
    "inter_arrival_ms",
    "replay_seq_seen",
    "distribution",
)


def _encode(value: Any) -> Any:
    """Encode list/dict values as JSON for storage; pass scalars through."""
    if isinstance(value, (list, dict)):
        return json.dumps(value)
    return value


def _decode(row: dict[str, Any]) -> dict[str, Any]:
    """Decode JSON-encoded columns back into Python objects."""
    out = dict(row)
    for col in _JSON_COLUMNS:
        if col in out and isinstance(out[col], str):
            try:
                out[col] = json.loads(out[col])
            except (json.JSONDecodeError, TypeError):
                pass
    return out


async def init_db() -> None:
    """Open the DB connection and apply the schema (idempotent)."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        await db.executescript(schema)
        await db.commit()


async def insert_session(session: dict[str, Any]) -> None:
    """Insert or replace a session row (keys from session.to_dict() + risk fields)."""
    cols = [
        "session_id", "timestamp", "src_ip", "dst_ip", "ip_version", "ike_version",
        "exchange_type", "exchange_type_name", "auth_method", "aggressive_mode",
        "nat_traversal", "pfs_enabled", "vpn_mode", "sa_lifetime_seconds",
        "retransmit_count", "proposals", "notify_payloads", "vendor_ids",
        "packet_deltas_ms", "risk_score", "verdict", "ai_confidence", "rule_score",
        "ike_anomaly", "esp_penalty", "rule_hit_count", "top_alert",
        "traffic_type", "traffic_confidence",
    ]
    placeholders = ", ".join("?" for _ in cols)
    values = [_encode(session.get(c)) for c in cols]
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            f"INSERT OR REPLACE INTO sessions ({', '.join(cols)}) VALUES ({placeholders})",
            values,
        )
        await db.commit()


async def insert_flow(flow: dict[str, Any]) -> None:
    """Insert or replace an ESP flow row (keys from flow.to_dict() + Model B output)."""
    cols = [
        "flow_id", "spi", "src_ip", "dst_ip", "ip_version", "pkt_count",
        "byte_count", "duration_s", "pkt_sizes", "inter_arrival_ms",
        "outbound_pkts", "inbound_pkts", "replay_seq_seen", "timestamp",
        "emit_reason", "traffic_type", "confidence", "distribution",
    ]
    placeholders = ", ".join("?" for _ in cols)
    values = [_encode(flow.get(c)) for c in cols]
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            f"INSERT OR REPLACE INTO esp_flows ({', '.join(cols)}) VALUES ({placeholders})",
            values,
        )
        await db.commit()


async def insert_rule_hits(session_id: str, rule_hits: list[dict[str, Any]]) -> None:
    """Insert rule hits for a session."""
    async with aiosqlite.connect(DB_PATH) as db:
        for hit in rule_hits:
            await db.execute(
                """INSERT INTO rule_hits
                   (session_id, rule_id, severity, description, evidence, reference, remediation)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    hit.get("rule_id"),
                    hit.get("severity"),
                    hit.get("description"),
                    hit.get("evidence"),
                    hit.get("reference"),
                    hit.get("remediation"),
                ),
            )
        await db.commit()


async def get_recent_rule_hits(limit: int = 5000) -> list[dict[str, Any]]:
    """Return the most recent rule hits across all sessions."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        # Join with sessions to order by timestamp (or just fetch rule_hits if order doesn't strictly matter for the matrix)
        cursor = await db.execute(
            """SELECT h.* FROM rule_hits h 
               JOIN sessions s ON h.session_id = s.session_id 
               ORDER BY s.timestamp DESC LIMIT ?""", 
            (limit,)
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]


async def insert_ml_result(
    session_id: str | None,
    flow_id: str | None,
    model: str,
    score: float | None,
    confidence: float | None,
    label: str | None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Insert an ML inference result row."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """INSERT INTO ml_results (session_id, flow_id, model, score, confidence, label, detail)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, flow_id, model, score, confidence, label, json.dumps(detail) if detail else None),
        )
        await db.commit()


async def list_sessions(limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return paginated session rows (most recent first)."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM sessions ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        rows = await cursor.fetchall()
        return [_decode(dict(r)) for r in rows]


async def get_session(session_id: str) -> dict[str, Any] | None:
    """Return a single session with its rule hits and ML results."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,))
        row = await cursor.fetchone()
        if row is None:
            return None
        session = _decode(dict(row))

        hits_cursor = await db.execute(
            "SELECT * FROM rule_hits WHERE session_id = ?", (session_id,)
        )
        session["rule_hits"] = [dict(r) for r in await hits_cursor.fetchall()]

        ml_cursor = await db.execute(
            "SELECT * FROM ml_results WHERE session_id = ?", (session_id,)
        )
        session["ml_results"] = [dict(r) for r in await ml_cursor.fetchall()]
        return session


async def list_flows(limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return paginated ESP flow rows (most recent first)."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM esp_flows ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        rows = await cursor.fetchall()
        return [_decode(dict(r)) for r in rows]


async def get_flow(flow_id: str) -> dict[str, Any] | None:
    """Return a single ESP flow with its ML results."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM esp_flows WHERE flow_id = ?", (flow_id,))
        row = await cursor.fetchone()
        if row is None:
            return None
        flow = _decode(dict(row))

        ml_cursor = await db.execute("SELECT * FROM ml_results WHERE flow_id = ?", (flow_id,))
        flow["ml_results"] = [dict(r) for r in await ml_cursor.fetchall()]
        return flow


async def get_stats() -> dict[str, Any]:
    """Return aggregate statistics: counts, cipher/DH histogram, alert history."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row

        async def scalar(sql: str, *params: Any) -> Any:
            cur = await db.execute(sql, params)
            row = await cur.fetchone()
            return row[0] if row else None

        session_count = await scalar("SELECT COUNT(*) FROM sessions")
        flow_count = await scalar("SELECT COUNT(*) FROM esp_flows")
        critical = await scalar("SELECT COUNT(*) FROM sessions WHERE verdict = 'CRITICAL'")
        warn = await scalar("SELECT COUNT(*) FROM sessions WHERE verdict = 'WARN'")
        safe = await scalar("SELECT COUNT(*) FROM sessions WHERE verdict = 'SAFE'")

        cipher_rows = await (await db.execute(
            "SELECT proposals FROM sessions WHERE proposals IS NOT NULL"
        )).fetchall()
        cipher_histogram: dict[str, int] = {}
        for row in cipher_rows:
            proposals = _decode({"proposals": row[0]})["proposals"]
            if not isinstance(proposals, list):
                continue
            for prop in proposals:
                for transform in prop.get("transforms", []):
                    if transform.get("type") == "ENCR":
                        name = transform.get("name", "unknown")
                        cipher_histogram[name] = cipher_histogram.get(name, 0) + 1

        return {
            "session_count": session_count,
            "flow_count": flow_count,
            "verdict_counts": {"SAFE": safe, "WARN": warn, "CRITICAL": critical},
            "cipher_histogram": cipher_histogram,
        }
