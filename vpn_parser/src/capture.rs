//! pcap crate integration: file (offline) and live capture with IPv4/IPv6
//! dispatch to the IKE / ESP / AH parsers.
//!
//! The core packet-processing loop runs GIL-free (via `py.allow_threads` in
//! lib.rs); this module only produces plain Rust data. The GIL is reacquired
//! in lib.rs to build `IKESession` / `ESPFlow` pyclass objects.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use uuid::Uuid;

const MAX_SESSIONS: usize = 10_000;
const SESSION_TIMEOUT_SECS: f64 = 30.0;

use crate::parser::esp::{EmitReason, FlowAccumulator, FlowKey, FlowState};
use crate::parser::ike::{
    exchange_type_name, parse_ike_header, IKEHeader, ProposalInternal, EXCH_V1_AGGRESSIVE,
    EXCH_V1_QUICK, EXCH_V2_AUTH, EXCH_V2_CHILD,
};
use crate::parser::ikev1::{extract_v1_auth_method, parse_v1_sa_body};
use crate::parser::ikev2::walk_v2_payloads;
use crate::parser::transforms::{lookup_status, TYPE_ENCR, TYPE_INTEG};

/// A completed IKE session (plain Rust data, converted to pyclass in lib.rs).
#[derive(Debug, Clone)]
pub struct SessionEvent {
    pub session_id: String,
    pub timestamp: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub ip_version: u8,
    pub ike_version: u8,
    pub exchange_type: u8,
    pub exchange_type_name: String,
    pub initiator_spi: String,
    pub responder_spi: String,
    pub sa_lifetime_seconds: Option<u32>,
    pub notify_payloads: Vec<String>,
    pub vendor_ids: Vec<String>,
    pub auth_method: String,
    pub pfs_enabled: Option<bool>,
    pub vpn_mode: String,
    pub aggressive_mode: bool,
    pub nat_traversal: bool,
    pub retransmit_count: u32,
    pub packet_deltas_ms: Vec<f64>,
    pub proposals: Vec<ProposalInternal>,
    pub child_sa_lifetime_seconds: Option<u32>,
    pub esp_anti_replay_disabled: Option<bool>,
    pub is_gateway_to_gateway: Option<bool>,
    pub id_payload: Option<String>,
    pub rfc4301_compliant_selectors: Option<bool>,
    pub fragmentation_negotiated: Option<bool>,
}

/// A completed ESP/AH flow (plain Rust data, converted to pyclass in lib.rs).
#[derive(Debug, Clone)]
pub struct FlowEvent {
    pub state: FlowState,
    pub reason: EmitReason,
}

/// Key correlating IKE messages into a session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    initiator_spi: String,
}

/// Accumulated state for one IKE session.
#[derive(Debug, Clone)]
struct SessionState {
    session_id: String,
    timestamp: String,
    src_ip: String,
    dst_ip: String,
    ip_version: u8,
    ike_version: u8,
    exchange_type: u8,
    exchange_type_name: String,
    initiator_spi: String,
    pub responder_spi: String,
    pub sa_lifetime_seconds: Option<u32>,
    pub notify_payloads: Vec<String>,
    pub vendor_ids: Vec<String>,
    pub auth_method: String,
    pub pfs_enabled: Option<bool>,
    pub vpn_mode: String,
    pub aggressive_mode: bool,
    pub nat_traversal: bool,
    pub retransmit_count: u32,
    pub packet_deltas_ms: Vec<f64>,
    pub proposals: Vec<ProposalInternal>,
    pub child_sa_lifetime_seconds: Option<u32>,
    pub esp_anti_replay_disabled: Option<bool>,
    pub is_gateway_to_gateway: Option<bool>,
    pub id_payload: Option<String>,
    pub rfc4301_compliant_selectors: Option<bool>,
    pub fragmentation_negotiated: Option<bool>,
    pub last_ts: f64,
    pub last_message_id: u32,
    pub last_message_ts: f64,
}

impl SessionState {
    fn new(header: &IKEHeader, ip_version: u8, ts: f64, src_ip: String, dst_ip: String) -> Self {
        SessionState {
            session_id: Uuid::new_v4().to_string(),
            timestamp: iso_now(),
            src_ip,
            dst_ip,
            ip_version,
            ike_version: header.ike_version(),
            exchange_type: header.exchange_type,
            exchange_type_name: exchange_type_name(header.ike_version(), header.exchange_type).to_string(),
            initiator_spi: header.initiator_spi.clone(),
            responder_spi: header.responder_spi.clone(),
            sa_lifetime_seconds: None,
            notify_payloads: Vec::new(),
            vendor_ids: Vec::new(),
            auth_method: String::new(),
            pfs_enabled: None,
            vpn_mode: "TUNNEL".to_string(),
            aggressive_mode: header.ike_version() == 1 && header.exchange_type == EXCH_V1_AGGRESSIVE,
            nat_traversal: false,
            retransmit_count: 0,
            packet_deltas_ms: Vec::new(),
            proposals: Vec::new(),
            child_sa_lifetime_seconds: None,
            esp_anti_replay_disabled: None,
            is_gateway_to_gateway: None,
            id_payload: None,
            rfc4301_compliant_selectors: None,
            fragmentation_negotiated: if header.ike_version() == 2 { Some(false) } else { None },
            last_ts: ts,
            last_message_id: header.message_id,
            last_message_ts: ts,
        }
    }

    fn to_event(&self) -> SessionEvent {
        SessionEvent {
            session_id: self.session_id.clone(),
            timestamp: self.timestamp.clone(),
            src_ip: self.src_ip.clone(),
            dst_ip: self.dst_ip.clone(),
            ip_version: self.ip_version,
            ike_version: self.ike_version,
            exchange_type: self.exchange_type,
            exchange_type_name: self.exchange_type_name.clone(),
            initiator_spi: self.initiator_spi.clone(),
            responder_spi: self.responder_spi.clone(),
            sa_lifetime_seconds: self.sa_lifetime_seconds,
            notify_payloads: self.notify_payloads.clone(),
            vendor_ids: self.vendor_ids.clone(),
            auth_method: self.auth_method.clone(),
            pfs_enabled: self.pfs_enabled,
            vpn_mode: self.vpn_mode.clone(),
            aggressive_mode: self.aggressive_mode,
            nat_traversal: self.nat_traversal,
            retransmit_count: self.retransmit_count,
            packet_deltas_ms: self.packet_deltas_ms.clone(),
            proposals: self.proposals.clone(),
            child_sa_lifetime_seconds: self.child_sa_lifetime_seconds,
            esp_anti_replay_disabled: self.esp_anti_replay_disabled,
            is_gateway_to_gateway: self.is_gateway_to_gateway,
            id_payload: self.id_payload.clone(),
            rfc4301_compliant_selectors: self.rfc4301_compliant_selectors,
            fragmentation_negotiated: self.fragmentation_negotiated,
        }
    }
}

/// Current wall-clock time as an ISO-8601 UTC string.
fn iso_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let millis = now.subsec_millis();
    // Format as RFC3339-ish UTC.
    let days = secs / 86400;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days as i64);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, m, d, hh, mm, ss, millis
    )
}

/// Convert days since 1970-01-01 to (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Result of processing a single packet.
pub(crate) enum PacketOutcome {
    IKE(SessionEvent),
    Flow(FlowEvent),
    None,
}

/// Processes packets into sessions and flows. Holds both accumulators.
pub struct CaptureProcessor {
    sessions: DashMap<SessionKey, SessionState>,
    recently_completed: DashMap<SessionKey, f64>,  // completion timestamp
    flows: FlowAccumulator,
    /// Whether we are in live mode (wall-clock timeouts) or file mode
    /// (pcap timestamp gaps).
    live: bool,
    last_timeout_check: std::cell::Cell<f64>,
}

impl CaptureProcessor {
    pub fn new(live: bool) -> Self {
        CaptureProcessor {
            sessions: DashMap::new(),
            recently_completed: DashMap::new(),
            flows: FlowAccumulator::new(),
            live,
            last_timeout_check: std::cell::Cell::new(0.0),
        }
    }

    /// Evict stale or excess IKE sessions to prevent memory exhaustion.
    fn check_all_timeouts(&self, now: f64) -> Vec<PacketOutcome> {
        let mut outcomes = Vec::new();
        if now - self.last_timeout_check.get() < 1.0 {
            return outcomes;
        }
        self.last_timeout_check.set(now);

        let stale_keys: Vec<SessionKey> = self.sessions.iter()
            .filter(|e| now - e.value().last_ts > SESSION_TIMEOUT_SECS)
            .map(|e| e.key().clone())
            .collect();
        for key in stale_keys {
            self.sessions.remove(&key);
        }
        
        while self.sessions.len() > MAX_SESSIONS {
            if let Some(oldest_key) = self.sessions.iter()
                .min_by(|a, b| a.value().last_ts.partial_cmp(&b.value().last_ts).unwrap_or(std::cmp::Ordering::Equal))
                .map(|e| e.key().clone())
            {
                self.sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        
        let old_completed: Vec<SessionKey> = self.recently_completed.iter()
            .filter(|e| now - *e.value() > 10.0)
            .map(|e| e.key().clone())
            .collect();
        for key in old_completed {
            self.recently_completed.remove(&key);
        }

        let timed_out = self.flows.check_timeouts(now);
        for e in timed_out {
            outcomes.push(PacketOutcome::Flow(FlowEvent { state: e.state, reason: e.reason }));
        }
        outcomes
    }

    /// Process one raw Ethernet frame with its timestamp (seconds).
    /// Returns any completed session or flow.
    pub fn process_frame(&self, frame: &[u8], ts: f64) -> Vec<PacketOutcome> {
        let Some(ip) = ethernet_ip(frame) else {
            return vec![PacketOutcome::None];
        };
        let mut outcomes = Vec::new();
        let outcome = match ip {
            IpFrame::V4 { src, dst, proto, payload } => {
                let mut src16 = [0u8; 16]; src16[12..16].copy_from_slice(&src);
                let mut dst16 = [0u8; 16]; dst16[12..16].copy_from_slice(&dst);
                self.dispatch(src16, dst16, 4, proto, &payload, ts)
            }
            IpFrame::V6 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 6, proto, &payload, ts)
            }
        };
        if !matches!(outcome, PacketOutcome::None) {
            outcomes.push(outcome);
        }
        let now_ts = if self.live { wall_clock_secs() } else { ts };
        outcomes.extend(self.check_all_timeouts(now_ts));
        if outcomes.is_empty() {
            vec![PacketOutcome::None]
        } else {
            outcomes
        }
    }

    fn dispatch(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        proto: u8,
        payload: &[u8],
        ts: f64,
    ) -> PacketOutcome {
        match proto {
            17 => self.process_udp(src, dst, ip_version, payload, ts),
            50 => self.process_esp(src, dst, ip_version, payload, ts, false),
            51 => self.process_esp(src, dst, ip_version, payload, ts, true),
            _ => PacketOutcome::None,
        }
    }

    fn process_udp(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        udp_segment: &[u8],
        ts: f64,
    ) -> PacketOutcome {
        if udp_segment.len() < 8 {
            return PacketOutcome::None;
        }
        let src_port = u16::from_be_bytes([udp_segment[0], udp_segment[1]]);
        let dst_port = u16::from_be_bytes([udp_segment[2], udp_segment[3]]);
        let mut body = &udp_segment[8..];

        // NAT-T encapsulation (RFC 3948)
        if (src_port == 4500 || dst_port == 4500)
            && body.len() >= 4 {
                if body[0..4] == [0, 0, 0, 0] {
                    // Non-ESP marker -> IKE packet
                    body = &body[4..];
                } else {
                    // UDP-encapsulated ESP packet
                    return self.process_esp(src, dst, ip_version, body, ts, false);
                }
            }

        let Ok((body_after_header, header)) = parse_ike_header(body) else {
            return PacketOutcome::None;
        };

        let key = SessionKey {
            initiator_spi: header.initiator_spi.clone(),
        };

        // Suppress retransmissions of recently completed sessions.
        if let Some(completed_ts) = self.recently_completed.get(&key) {
            if ts - *completed_ts < 10.0 {
                return PacketOutcome::None;
            } else {
                drop(completed_ts);
                self.recently_completed.remove(&key);
            }
        }

        // Layer 2/3 fields to be recorded into the session state.
        let ike_ver = header.ike_version();
        let exchange = header.exchange_type;
        let responder_spi = header.responder_spi.clone();

        // The DashMap entry (and its RefMut) must be dropped before any
        // `self.sessions.remove/remove_*` call below, otherwise re-acquiring the
        // shard lock deadlocks. All accumulation is scoped to this block.
        {
            if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_SESSIONS {
                return PacketOutcome::None; // Prevent memory DoS from unbounded IKE session creation
            }
            let mut entry = self.sessions.entry(key.clone()).or_insert_with(|| {
                SessionState::new(
                    &header,
                    ip_version,
                    ts,
                    crate::format_ip(src, ip_version),
                    crate::format_ip(dst, ip_version),
                )
            });
            let state = entry.value_mut();

            // Retransmit detection: duplicate message_id within 2s window.
            if header.message_id == state.last_message_id && ts - state.last_message_ts <= 2.0 {
                state.retransmit_count += 1;
            }
            state.last_message_id = header.message_id;
            state.last_message_ts = ts;

            // Track inter-packet deltas (bounded to prevent memory exhaustion).
            if state.packet_deltas_ms.len() < 100 {
                let delta = (ts - state.last_ts) * 1000.0;
                state.packet_deltas_ms.push(delta);
            }
            state.last_ts = ts;

            // NAT-T: port 4500 on either side.
            if src_port == 4500 || dst_port == 4500 {
                state.nat_traversal = true;
            }

            // A key created from the very first (initiator) SA_* packet may have
            // been formed with an empty responder SPI; backfill it once known.
            if state.responder_spi.is_empty() && !responder_spi.is_empty() {
                state.responder_spi = responder_spi.clone();
            }

            // Parse payload chain by version.
            match ike_ver {
                2 => {
                    if let Ok(res) = walk_v2_payloads(header.next_payload, body_after_header, header.length) {
                        if !res.proposals.is_empty() {
                            state.proposals = res.proposals;
                        }
                        if let Some(lifetime) = res.sa_lifetime_seconds {
                            if exchange == EXCH_V2_CHILD {
                                state.child_sa_lifetime_seconds = Some(lifetime);
                            } else {
                                state.sa_lifetime_seconds = Some(lifetime);
                            }
                        }
                        if res.id_payload.is_some() {
                            state.id_payload = res.id_payload.clone();
                        }
                        if res.has_fragmentation {
                            state.fragmentation_negotiated = Some(true);
                        }
                        if !res.notify_payloads.is_empty() {
                            state.notify_payloads = res.notify_payloads;
                        }
                        if !res.vendor_ids.is_empty() {
                            state.vendor_ids = res.vendor_ids;
                        }
                        if res.has_nat_t_vendor {
                            state.nat_traversal = true;
                        }
                        // PFS: CREATE_CHILD_SA with a DH transform in proposals.
                        if exchange == EXCH_V2_CHILD {
                            state.pfs_enabled = Some(state
                                .proposals
                                .iter()
                                .any(|p| p.transforms.iter().any(|t| t.transform_type == "DH")));
                        }
                    }
                }
                1
                    // IKEv1 SA payload is the first payload (next_payload == 1).
                    if header.next_payload == 1 && body_after_header.len() >= 4 => {
                        let sa_len = u16::from_be_bytes([body_after_header[2], body_after_header[3]]) as usize;
                        if sa_len >= 4 && sa_len <= body_after_header.len() {
                            let sa_body = &body_after_header[4..sa_len];
                            if let Ok((_, proposals)) = parse_v1_sa_body(sa_body) {
                                if !proposals.is_empty() {
                                    state.proposals = proposals;
                                }
                            }
                            if let Some(auth) = extract_v1_auth_method(sa_body) {
                                state.auth_method = auth;
                            }
                        }
                    }
                _ => {}
            }
        }

        // Live-mode emission: consider the handshake complete (and thus
        // release this accumulated session for downstream processing) when the
        // SA-establishing exchange for that IKE version is observed. Without
        // this, sessions only ever surface on stop_capture()/EOF flush.
        let complete = match ike_ver {
            2 => exchange == EXCH_V2_AUTH,
            1 => exchange == EXCH_V1_QUICK,
            _ => false,
        };
        if complete {
            if let Some((_, done)) = self.sessions.remove(&key) {
                self.recently_completed.insert(key, ts);
                return PacketOutcome::IKE(done.to_event());
            }
        }

        PacketOutcome::None
    }

    fn process_esp(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        payload: &[u8],
        ts: f64,
        is_ah: bool,
    ) -> PacketOutcome {
        let (spi, seq) = if is_ah {
            let Ok((_, h)) = crate::parser::ah::parse_ah_header(payload) else {
                return PacketOutcome::None;
            };
            (h.spi, h.seq)
        } else {
            let Ok((_, h)) = crate::parser::esp::parse_esp_header(payload) else {
                return PacketOutcome::None;
            };
            (h.spi, h.seq)
        };

        let key = FlowKey {
            spi,
            src_ip: src,
            dst_ip: dst,
        };
        let flow_id = Uuid::new_v4().to_string();
        let is_outbound = true;
        let size = payload.len() as u32;

        if let Some(emitted) = self.flows.record_packet(
            key,
            flow_id,
            ip_version,
            size,
            ts,
            seq,
            is_outbound,
            iso_now(),
        ) {
            return PacketOutcome::Flow(FlowEvent {
                state: emitted.state,
                reason: emitted.reason,
            });
        }



        PacketOutcome::None
    }

    /// Flush all open sessions and flows (EOF / stop). Returns all events.
    pub fn flush(&self) -> (Vec<SessionEvent>, Vec<FlowEvent>) {
        let mut sessions = Vec::new();
        let keys: Vec<SessionKey> = self.sessions.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, state)) = self.sessions.remove(&key) {
                sessions.push(state.to_event());
            }
        }
        let flows = self
            .flows
            .flush_all()
            .into_iter()
            .map(|e| FlowEvent {
                state: e.state,
                reason: e.reason,
            })
            .collect();
        (sessions, flows)
    }
}

/// Wall-clock time in seconds since epoch.
fn wall_clock_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// An IP frame extracted from an Ethernet frame.
enum IpFrame {
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        payload: Vec<u8>,
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        proto: u8,
        payload: Vec<u8>,
    },
}

/// Extract the IP frame from an Ethernet frame (handles VLAN 0x8100).
fn ethernet_ip(frame: &[u8]) -> Option<IpFrame> {
    if frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    let mut ethertype = ethertype;
    // Handle up to a couple of VLAN tags.
    for _ in 0..2 {
        if ethertype == 0x8100 {
            if frame.len() < offset + 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }
    let ip = &frame[offset..];
    match ethertype {
        0x0800 => ipv4(ip),
        0x86DD => ipv6(ip),
        _ => None,
    }
}

fn ipv4(packet: &[u8]) -> Option<IpFrame> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let proto = packet[9];
    // Skip string formatting for non-VPN protocols (UDP=17, ESP=50, AH=51)
    if proto != 17 && proto != 50 && proto != 51 {
        return None;
    }
    let mut src = [0u8; 4];
    src.copy_from_slice(&packet[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&packet[16..20]);
    Some(IpFrame::V4 {
        src,
        dst,
        proto,
        payload: packet[ihl..].to_vec(),
    })
}

fn ipv6(packet: &[u8]) -> Option<IpFrame> {
    if packet.len() < 40 {
        return None;
    }
    let mut next_header = packet[6];
    let mut offset = 40;

    // Walk through IPv6 extension headers (RFC 8200)
    while offset < packet.len() {
        match next_header {
            // Hop-by-Hop (0), Routing (43), Destination Options (60), Mobility (135), HIP (139), Shim6 (140)
            0 | 43 | 60 | 135 | 139 | 140 => {
                if offset + 2 > packet.len() {
                    return None;
                }
                let ext_len = packet[offset + 1] as usize;
                let header_len = (ext_len + 1) * 8;
                if offset + header_len > packet.len() {
                    return None;
                }
                next_header = packet[offset];
                offset += header_len;
            }
            // Fragment header (44)
            44 => {
                if offset + 8 > packet.len() {
                    return None;
                }
                next_header = packet[offset];
                offset += 8;
            }
            // 51 (AH) is technically an extension header, but we want our dispatch to handle it.
            // Any other protocol (17 UDP, 50 ESP, etc.) ends the extension header chain.
            _ => break,
        }
    }

    // Skip formatting for non-VPN protocols
    if next_header != 17 && next_header != 50 && next_header != 51 {
        return None;
    }

    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);

    Some(IpFrame::V6 {
        src,
        dst,
        proto: next_header,
        payload: packet[offset..].to_vec(),
    })
}

/// Parse a `.pcap` file, returning all sessions and flows.
pub fn parse_pcap_file(path: &str) -> Result<(Vec<SessionEvent>, Vec<FlowEvent>), String> {
    let mut cap = pcap::Capture::from_file(path).map_err(|e| e.to_string())?;
    let processor = CaptureProcessor::new(false);
    let mut sessions = Vec::new();
    let mut flows = Vec::new();

    while let Ok(packet) = cap.next_packet() {
        let ts = packet.header.ts.tv_sec as f64 + packet.header.ts.tv_usec as f64 / 1_000_000.0;
        for outcome in processor.process_frame(packet.data, ts) {
            match outcome {
                PacketOutcome::IKE(s) => sessions.push(s),
                PacketOutcome::Flow(f) => flows.push(f),
                PacketOutcome::None => {}
            }
        }
    }

    let (s, f) = processor.flush();
    sessions.extend(s);
    flows.extend(f);
    Ok((sessions, flows))
}

/// Live capture loop. Runs on a background thread; invokes the provided
/// callbacks (Python callables) for each completed session/flow. Polls the
/// stop flag so `stop_capture()` can terminate the loop.
pub fn run_live_capture(
    interface: &str,
    on_session: pyo3::Py<pyo3::PyAny>,
    on_flow: pyo3::Py<pyo3::PyAny>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    let mut cap = pcap::Capture::from_device(interface)
        .map_err(|e| e.to_string())?
        .promisc(true)
        .immediate_mode(true)
        .open()
        .map_err(|e| e.to_string())?;
    cap.filter("udp port 500 or udp port 4500 or ip proto 50 or ip6 proto 50 or ip proto 51 or ip6 proto 51", true)
        .map_err(|e| e.to_string())?;
    let mut cap = cap.setnonblock().map_err(|e| e.to_string())?;

    let processor = CaptureProcessor::new(true);
    let mut sessions = Vec::new();
    let mut flows = Vec::new();

    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        match cap.next_packet() {
            Ok(packet) => {
                let ts = packet.header.ts.tv_sec as f64 + packet.header.ts.tv_usec as f64 / 1_000_000.0;
                for outcome in processor.process_frame(packet.data, ts) {
                    match outcome {
                        PacketOutcome::IKE(s) => sessions.push(s),
                        PacketOutcome::Flow(f) => flows.push(f),
                        PacketOutcome::None => {}
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // No packet available; loop and re-check the stop flag.
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            Err(_) => break,
        }
        if !sessions.is_empty() || !flows.is_empty() {
            let s = std::mem::take(&mut sessions);
            let f = std::mem::take(&mut flows);
            emit_events(&on_session, &on_flow, s, f);
        }
    }

    let (s, f) = processor.flush();
    emit_events(&on_session, &on_flow, s, f);
    Ok(())
}

/// Convert plain Rust events to pyclass objects and invoke the Python
/// callbacks. Requires the GIL (called from lib.rs with GIL held).
fn emit_events(
    on_session: &pyo3::Py<pyo3::PyAny>,
    on_flow: &pyo3::Py<pyo3::PyAny>,
    sessions: Vec<SessionEvent>,
    flows: Vec<FlowEvent>,
) {
    pyo3::Python::with_gil(|py| {
        for s in sessions {
            let obj = crate::models::session_to_py(py, &s);
            if let Ok(obj) = obj {
                let _ = on_session.call1(py, (obj,));
            }
        }
        for f in flows {
            let obj = crate::models::flow_to_py(py, &f);
            if let Ok(obj) = obj {
                let _ = on_flow.call1(py, (obj,));
            }
        }
    });
}

/// Helper to build a `SessionEvent` from a `SessionState` (used by tests).
#[allow(dead_code)]
fn session_event_from_state(state: &SessionState) -> SessionEvent {
    state.to_event()
}

/// Compute the weakest-proposal score (plan.md §6.1 feature 20) for a set of
/// proposals. Exposed for the backend's `min_proposal_score` feature.
#[allow(dead_code)]
pub fn min_proposal_score(proposals: &[ProposalInternal]) -> f64 {
    let mut worst = 0.0f64;
    for p in proposals {
        for t in &p.transforms {
            let status = match t.transform_type.as_str() {
                "ENCR" => lookup_status(TYPE_ENCR, t.id),
                "INTEG" => lookup_status(TYPE_INTEG, t.id),
                _ => continue,
            };
            let score = status.score();
            if score > worst {
                worst = score;
            }
        }
    }
    worst
}

/// A map used to deduplicate session keys during tests.
#[allow(dead_code)]
type SessionMap = HashMap<SessionKey, SessionState>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_conversion() {
        // 1970-01-01
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2026-08-29
        let days = 20694; // approx days since epoch for 2026-08-29
        let (y, m, d) = civil_from_days(days);
        assert_eq!((y, m, d), (2026, 8, 29));
    }

    #[test]
    fn ipv4_dispatch() {
        // Build a minimal IPv4 UDP packet to port 500 with a fake IKE header.
        let mut frame = vec![0u8; 14 + 20 + 8 + 28];
        // Ethernet: dst(6) src(6) ethertype 0x0800
        frame[12] = 0x08;
        frame[13] = 0x00;
        // IPv4 header
        frame[14] = 0x45; // version 4, ihl 5
        frame[14 + 9] = 17; // UDP
        frame[14 + 12] = 10;
        frame[14 + 13] = 0;
        frame[14 + 14] = 0;
        frame[14 + 15] = 1;
        frame[14 + 16] = 10;
        frame[14 + 17] = 0;
        frame[14 + 18] = 0;
        frame[14 + 19] = 2;
        // UDP header: src port 500, dst port 500, len, checksum
        let udp_off = 14 + 20;
        frame[udp_off] = 0x01;
        frame[udp_off + 1] = 0xF4; // 500
        frame[udp_off + 2] = 0x01;
        frame[udp_off + 3] = 0xF4; // 500
        // IKE header: version 0x20 (IKEv2), exchange 34
        let ike_off = udp_off + 8;
        frame[ike_off + 16] = 0x01; // next payload SA
        frame[ike_off + 17] = 0x20; // version
        frame[ike_off + 18] = 34; // exchange
        frame[ike_off + 24..ike_off + 28].copy_from_slice(&[0, 0, 0, 28]); // length

        let proc = CaptureProcessor::new(false);
        let outcomes = proc.process_frame(&frame, 0.0);
        assert!(outcomes.len() == 1 && matches!(outcomes[0], PacketOutcome::None));
        // Session should be accumulated.
        assert_eq!(proc.sessions.len(), 1);
        let (sessions, _) = proc.flush();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].src_ip, "10.0.0.1");
        assert_eq!(sessions[0].dst_ip, "10.0.0.2");
        assert_eq!(sessions[0].ike_version, 2);
        assert_eq!(sessions[0].exchange_type_name, "IKE_SA_INIT");
    }

    #[test]
    fn non_ip_frame_ignored() {
        let proc = CaptureProcessor::new(false);
        let outcomes = proc.process_frame(&[0u8; 14], 0.0);
        assert!(outcomes.len() == 1 && matches!(outcomes[0], PacketOutcome::None));
        assert!(proc.sessions.is_empty());
    }

    #[test]
    fn min_proposal_score_weakest_wins() {
        use crate::parser::ike::TransformInternal;
        let good = ProposalInternal {
            num: 1,
            protocol: "IKE".to_string(),
            transforms: vec![TransformInternal {
                transform_type: "ENCR".to_string(),
                id: 18,
                name: "AES-GCM-16".to_string(),
                keylen: 256,
            }],
        };
        let weak = ProposalInternal {
            num: 2,
            protocol: "IKE".to_string(),
            transforms: vec![TransformInternal {
                transform_type: "ENCR".to_string(),
                id: 2,
                name: "DES".to_string(),
                keylen: 64,
            }],
        };
        assert_eq!(min_proposal_score(std::slice::from_ref(&good)), 0.0);
        assert_eq!(min_proposal_score(&[good, weak]), 1.0);
    }

    #[test]
    fn ipv6_extension_headers() {
        // Frame with IPv6 Hop-By-Hop (0) and Fragment (44) before UDP (17)
        let mut frame = vec![0u8; 14 + 40 + 8 + 8 + 8 + 28];
        frame[12] = 0x86; frame[13] = 0xDD; // IPv6 ethertype
        frame[14] = 0x60; // IPv6 version 6
        frame[14 + 6] = 0; // Next header = Hop-By-Hop
        
        let hbh_off = 14 + 40;
        frame[hbh_off] = 44; // Next = Fragment
        frame[hbh_off + 1] = 0; // len = 0 (8 bytes total)
        
        let frag_off = hbh_off + 8;
        frame[frag_off] = 17; // Next = UDP
        
        let udp_off = frag_off + 8;
        frame[udp_off] = 0x01; frame[udp_off + 1] = 0xF4; // src 500
        frame[udp_off + 2] = 0x01; frame[udp_off + 3] = 0xF4; // dst 500
        
        // IKE header
        let ike_off = udp_off + 8;
        frame[ike_off + 16] = 0x01; // SA
        frame[ike_off + 17] = 0x20; // IKEv2
        frame[ike_off + 18] = 34; // IKE_SA_INIT
        frame[ike_off + 24..ike_off + 28].copy_from_slice(&[0, 0, 0, 28]); // len

        let proc = CaptureProcessor::new(false);
        proc.process_frame(&frame, 0.0);
        assert_eq!(proc.sessions.len(), 1);
    }

    #[test]
    fn natt_ike() {
        // UDP 4500 with Non-ESP Marker (4 bytes of 0)
        let mut frame = vec![0u8; 14 + 20 + 8 + 4 + 28];
        frame[12] = 0x08; frame[13] = 0x00;
        frame[14] = 0x45; frame[14 + 9] = 17;
        
        let udp_off = 14 + 20;
        frame[udp_off] = 0x11; frame[udp_off + 1] = 0x94; // src 4500
        frame[udp_off + 2] = 0x11; frame[udp_off + 3] = 0x94; // dst 4500
        
        let marker_off = udp_off + 8;
        frame[marker_off..marker_off + 4].copy_from_slice(&[0, 0, 0, 0]);
        
        let ike_off = marker_off + 4;
        frame[ike_off + 16] = 0x01; 
        frame[ike_off + 17] = 0x20; 
        frame[ike_off + 18] = 34; 
        frame[ike_off + 24..ike_off + 28].copy_from_slice(&[0, 0, 0, 28]);

        let proc = CaptureProcessor::new(false);
        proc.process_frame(&frame, 0.0);
        assert_eq!(proc.sessions.len(), 1);
        let (sessions, _) = proc.flush();
        assert!(sessions[0].nat_traversal);
    }

    #[test]
    fn natt_esp() {
        // UDP 4500 with non-zero SPI (ESP packet)
        let mut frame = vec![0u8; 14 + 20 + 8 + 12];
        frame[12] = 0x08; frame[13] = 0x00;
        frame[14] = 0x45; frame[14 + 9] = 17;
        
        let udp_off = 14 + 20;
        frame[udp_off] = 0x11; frame[udp_off + 1] = 0x94; // 4500
        frame[udp_off + 2] = 0x11; frame[udp_off + 3] = 0x94; // 4500
        
        let esp_off = udp_off + 8;
        frame[esp_off..esp_off + 4].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]); // SPI
        frame[esp_off + 4..esp_off + 8].copy_from_slice(&[0, 0, 0, 1]); // Seq

        let proc = CaptureProcessor::new(false);
        proc.process_frame(&frame, 0.0);
        
        // Wait, flows don't appear in proc.flows immediately as an event unless timeout or 50 packets.
        // We can just check that flush() returns a flow with the correct SPI.
        let (_, flows) = proc.flush();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].state.spi, 0x12345678);
    }
}
