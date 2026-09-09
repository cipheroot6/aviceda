-- VPN Analyser — SQLite schema (plan_rust.md §4.6, §13).
-- First line MUST be PRAGMA journal_mode=WAL — enables concurrent reads
-- (WebSocket broadcast) during writes (session ingestion) without lock contention.

PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS sessions (
    session_id          TEXT PRIMARY KEY,
    timestamp           TEXT,
    src_ip              TEXT,
    dst_ip              TEXT,
    ip_version          INTEGER,
    ike_version         INTEGER,
    exchange_type       INTEGER,
    exchange_type_name  TEXT,
    auth_method         TEXT,
    aggressive_mode     INTEGER,
    nat_traversal       INTEGER,
    pfs_enabled         INTEGER,
    vpn_mode            TEXT,
    sa_lifetime_seconds INTEGER,
    retransmit_count    INTEGER,
    proposals           TEXT,
    notify_payloads     TEXT,
    vendor_ids          TEXT,
    packet_deltas_ms    TEXT,
    -- risk fields (aggregator output)
    risk_score          REAL,
    verdict             TEXT,
    ai_confidence       REAL,
    rule_score          REAL,
    ike_anomaly         REAL,
    esp_penalty         REAL,
    rule_hit_count      INTEGER,
    top_alert           TEXT,
    traffic_type        TEXT,
    traffic_confidence  REAL
);

CREATE TABLE IF NOT EXISTS esp_flows (
    flow_id          TEXT PRIMARY KEY,
    spi              TEXT,
    src_ip           TEXT,
    dst_ip           TEXT,
    ip_version       INTEGER,
    pkt_count        INTEGER,
    byte_count       INTEGER,
    duration_s       REAL,
    pkt_sizes        TEXT,
    inter_arrival_ms TEXT,
    outbound_pkts    INTEGER,
    inbound_pkts     INTEGER,
    replay_seq_seen  TEXT,
    timestamp        TEXT,
    emit_reason      TEXT,
    -- Model B output
    traffic_type     TEXT,
    confidence       REAL,
    distribution     TEXT
);

CREATE TABLE IF NOT EXISTS rule_hits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL,
    rule_id     TEXT,
    severity    TEXT,
    description TEXT,
    evidence    TEXT,
    reference   TEXT,
    remediation TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions (session_id)
);

CREATE TABLE IF NOT EXISTS ml_results (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT,
    flow_id     TEXT,
    model       TEXT,
    score       REAL,
    confidence  REAL,
    label       TEXT,
    detail      TEXT
);

CREATE INDEX IF NOT EXISTS idx_rule_hits_session_id ON rule_hits(session_id);
CREATE INDEX IF NOT EXISTS idx_ml_results_session_id ON ml_results(session_id);
CREATE INDEX IF NOT EXISTS idx_ml_results_flow_id ON ml_results(flow_id);
CREATE INDEX IF NOT EXISTS idx_sessions_timestamp ON sessions(timestamp);

