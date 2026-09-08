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


async def update_session_risk(session_id: str, risk_score: float, verdict: str, ai_confidence: float, esp_penalty: float, traffic_type: str, traffic_confidence: float) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """UPDATE sessions 
               SET risk_score = ?, verdict = ?, ai_confidence = ?, esp_penalty = ?, traffic_type = ?, traffic_confidence = ?
               WHERE session_id = ?""",
            (risk_score, verdict, ai_confidence, esp_penalty, traffic_type, traffic_confidence, session_id)
        )
        await db.commit()

async def get_latest_session_by_ips(src_ip: str, dst_ip: str) -> dict[str, Any] | None:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            """SELECT * FROM sessions 
               WHERE (src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?)
               ORDER BY timestamp DESC LIMIT 1""",
            (src_ip, dst_ip, dst_ip, src_ip)
        )
        row = await cursor.fetchone()
        return dict(row) if row else None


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

async def get_ml_result(session_id: str, model: str) -> dict[str, Any] | None:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM ml_results WHERE session_id = ? AND model = ? ORDER BY id DESC LIMIT 1",
            (session_id, model)
        )
        row = await cursor.fetchone()
        return dict(row) if row else None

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


async def _compute_stats(db: aiosqlite.Connection, session_filter: str = "", params: list[Any] | None = None) -> dict[str, Any]:
    if params is None:
        params = []
    
    where_clause = f"WHERE {session_filter}" if session_filter else ""
    where_and_clause = f"AND {session_filter}" if session_filter else ""

    async def scalar(sql: str, p: list[Any]) -> Any:
        cur = await db.execute(sql, p)
        row = await cur.fetchone()
        return row[0] if row else 0

    session_count = await scalar(f"SELECT COUNT(*) FROM sessions {where_clause}", params)
    
    # If filtering by session IDs, we might not have flow filtering easily unless flows are linked by session_id.
    # But wait, esp_flows doesn't have a session_id column in this schema.
    # So if filtering by session, flow_count can just be 0 or we skip it, but let's just use total flow count if no filter.
    if session_filter:
        flow_count = 0 
    else:
        flow_count = await scalar("SELECT COUNT(*) FROM esp_flows", [])

    critical = await scalar(f"SELECT COUNT(*) FROM sessions WHERE verdict = 'CRITICAL' {where_and_clause}", params)
    warn = await scalar(f"SELECT COUNT(*) FROM sessions WHERE verdict = 'WARN' {where_and_clause}", params)
    safe = await scalar(f"SELECT COUNT(*) FROM sessions WHERE verdict = 'SAFE' {where_and_clause}", params)

    # Traffic Distribution
    traffic_rows = await (await db.execute(f"SELECT traffic_type, COUNT(*) as c FROM sessions {where_clause} GROUP BY traffic_type", params)).fetchall()
    traffic_distribution = []
    for r in traffic_rows:
        t_type = r[0] if r[0] else "Unknown"
        traffic_distribution.append({"name": t_type, "value": r[1]})

    # Proposals parsing for DH and Ciphers
    cipher_rows = await (await db.execute(f"SELECT proposals FROM sessions WHERE proposals IS NOT NULL {where_and_clause}", params)).fetchall()
    cipher_hist: dict[str, int] = {}
    dh_hist: dict[str, int] = {}
    
    for row in cipher_rows:
        proposals = _decode({"proposals": row[0]})["proposals"]
        if not isinstance(proposals, list):
            continue
        for prop in proposals:
            for transform in prop.get("transforms", []):
                t_type = transform.get("type")
                name = transform.get("name", "unknown")
                if t_type == "ENCR":
                    cipher_hist[name] = cipher_hist.get(name, 0) + 1
                elif t_type == "DH":
                    dh_hist[name] = dh_hist.get(name, 0) + 1

    cipher_modes = [{"name": k, "value": v} for k, v in cipher_hist.items()]
    dh_groups = [{"name": k, "value": v} for k, v in dh_hist.items()]

    return {
        "session_count": session_count,
        "flow_count": flow_count,
        "verdict_counts": {"SAFE": safe, "WARN": warn, "CRITICAL": critical},
        "traffic_distribution": traffic_distribution,
        "cipher_modes": cipher_modes,
        "dh_groups": dh_groups,
    }


async def get_stats() -> dict[str, Any]:
    """Return aggregate statistics for all sessions."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        return await _compute_stats(db)


async def get_stats_for_sessions(session_ids: list[str]) -> dict[str, Any]:
    """Return aggregate statistics isolated to specific sessions."""
    if not session_ids:
        return {
            "session_count": 0, "flow_count": 0,
            "verdict_counts": {"SAFE": 0, "WARN": 0, "CRITICAL": 0},
            "traffic_distribution": [], "cipher_modes": [], "dh_groups": []
        }
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        placeholders = ",".join("?" for _ in session_ids)
        return await _compute_stats(db, f"session_id IN ({placeholders})", session_ids)
