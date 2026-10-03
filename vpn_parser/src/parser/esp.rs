//! ESP (RFC 4303) header parsing and flow accumulation.
//!
//! Flows are keyed by (SPI, src, dst) and accumulated in a sharded DashMap.
//! A flow is emitted when:
//! - packet count reaches 50 (`packet_count`), OR
//! - (live) 30s wall-clock timeout, OR
//! - (file) pcap timestamp gap > 30s, OR
//! - EOF force-flush (`eof`).
//!
//! Anti-replay tracking keeps the last N sequence numbers in a ring buffer.

use dashmap::DashMap;
use nom::number::complete::be_u32;
use nom::IResult;

/// Emit thresholds.
pub const EMIT_PACKET_COUNT: u64 = 50;
pub const EMIT_TIMEOUT_SECS: f64 = 30.0;
/// Number of recent sequence numbers retained for anti-replay tracking.
pub const REPLAY_RING_SIZE: usize = 64;

/// Reason a flow was emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitReason {
    PacketCount,
    Timeout,
    Eof,
}

impl EmitReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EmitReason::PacketCount => "packet_count",
            EmitReason::Timeout => "timeout",
            EmitReason::Eof => "eof",
        }
    }
}

/// Parsed ESP header (RFC 4303): SPI (4) + sequence number (4).
#[derive(Debug, Clone)]
pub struct ESPHeader {
    pub spi: u32,
    pub seq: u32,
}

/// Parse the 8-byte ESP header. Returns `Err` on malformed input.
pub fn parse_esp_header(input: &[u8]) -> IResult<&[u8], ESPHeader> {
    let (input, spi) = be_u32(input)?;
    let (input, seq) = be_u32(input)?;
    Ok((input, ESPHeader { spi, seq }))
}

/// Key identifying an ESP/AH flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub spi: u32,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
}

/// Accumulated state for a single ESP/AH flow.
#[derive(Debug, Clone)]
pub struct FlowState {
    pub flow_id: String,
    pub spi: u32,
    pub src_ip: String,
    pub dst_ip: String,
    pub ip_version: u8,
    pub pkt_count: u64,
    pub byte_count: u64,
    pub first_ts: f64,
    pub last_ts: f64,
    pub pkt_sizes: Vec<u32>,
    pub inter_arrival_ms: Vec<f64>,
    pub outbound_pkts: u64,
    pub inbound_pkts: u64,
    pub replay_seq_seen: Vec<u32>,
    pub timestamp: String,
}

impl FlowState {
    fn new(flow_id: String, spi: u32, src_ip: String, dst_ip: String, ip_version: u8, ts: f64) -> Self {
        FlowState {
            flow_id,
            spi,
            src_ip,
            dst_ip,
            ip_version,
            pkt_count: 0,
            byte_count: 0,
            first_ts: ts,
            last_ts: ts,
            pkt_sizes: Vec::new(),
            inter_arrival_ms: Vec::new(),
            outbound_pkts: 0,
            inbound_pkts: 0,
            replay_seq_seen: Vec::new(),
            timestamp: String::new(),
        }
    }

    /// Record one packet into the flow. `is_outbound` is a heuristic based on
    /// whether the packet's src matches the flow's src.
    fn record(&mut self, size: u32, ts: f64, seq: u32, is_outbound: bool) {
        if self.pkt_count > 0 {
            let delta_ms = (ts - self.last_ts) * 1000.0;
            self.inter_arrival_ms.push(delta_ms);
        }
        self.last_ts = ts;
        self.pkt_count += 1;
        self.byte_count += size as u64;
        self.pkt_sizes.push(size);
        if is_outbound {
            self.outbound_pkts += 1;
        } else {
            self.inbound_pkts += 1;
        }
        // Anti-replay ring: keep last N sequence numbers.
        if self.replay_seq_seen.len() >= REPLAY_RING_SIZE {
            self.replay_seq_seen.remove(0);
        }
        self.replay_seq_seen.push(seq);
    }

    pub fn duration_s(&self) -> f64 {
        (self.last_ts - self.first_ts).max(0.0)
    }
}

/// A completed flow ready to be emitted.
#[derive(Debug, Clone)]
pub struct EmittedFlow {
    pub state: FlowState,
    pub reason: EmitReason,
}

/// ESP/AH flow accumulator backed by a sharded DashMap.
pub struct FlowAccumulator {
    pub flows: DashMap<FlowKey, FlowState>,
}

impl Default for FlowAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowAccumulator {
    pub fn new() -> Self {
        FlowAccumulator {
            flows: DashMap::new(),
        }
    }

    /// Record an ESP/AH packet. Returns an emitted flow if the packet caused
    /// the flow to cross an emit threshold (packet count or timeout).
    pub fn record_packet(
        &self,
        key: FlowKey,
        flow_id: String,
        ip_version: u8,
        size: u32,
        ts: f64,
        seq: u32,
        is_outbound: bool,
        timestamp: String,
    ) -> Option<EmittedFlow> {
        if !self.flows.contains_key(&key) && self.flows.len() >= 10_000 {
            return None; // Prevent memory DoS from unbounded flow creation
        }
        let spi = key.spi;
        let mut entry = self.flows.entry(key.clone()).or_insert_with(|| {
            let src_str = crate::format_ip(key.src_ip, ip_version);
            let dst_str = crate::format_ip(key.dst_ip, ip_version);
            FlowState::new(flow_id, spi, src_str, dst_str, ip_version, ts)
        });
        let state = entry.value_mut();
        state.record(size, ts, seq, is_outbound);
        state.timestamp = timestamp;

        if state.pkt_count >= EMIT_PACKET_COUNT {
            let emitted = EmittedFlow {
                state: state.clone(),
                reason: EmitReason::PacketCount,
            };
            // Reset counters but keep identity for the next window
            state.pkt_count = 0;
            state.byte_count = 0;
            state.pkt_sizes.clear();
            state.inter_arrival_ms.clear();
            state.replay_seq_seen.clear();
            state.first_ts = state.last_ts;
            return Some(emitted);
        }
        None
    }

    /// Check for timeout-based emission. Called with the current time (wall
    /// clock in live mode, pcap timestamp in file mode). Returns all flows
    /// whose last packet is older than the timeout.
    pub fn check_timeouts(&self, now: f64) -> Vec<EmittedFlow> {
        let mut emitted = Vec::new();
        let keys: Vec<FlowKey> = self.flows.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            let should_emit = self
                .flows
                .get(&key)
                .map(|s| now - s.last_ts > EMIT_TIMEOUT_SECS)
                .unwrap_or(false);
            if should_emit {
                if let Some((_, state)) = self.flows.remove(&key) {
                    emitted.push(EmittedFlow {
                        state,
                        reason: EmitReason::Timeout,
                    });
                }
            }
        }
        emitted
    }

    /// Force-flush all remaining flows (EOF). Returns all open flows.
    pub fn flush_all(&self) -> Vec<EmittedFlow> {
        let mut emitted = Vec::new();
        let keys: Vec<FlowKey> = self.flows.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, state)) = self.flows.remove(&key) {
                emitted.push(EmittedFlow {
                    state,
                    reason: EmitReason::Eof,
                });
            }
        }
        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(spi: u32) -> FlowKey {
        let mut src = [0u8; 16]; src[12..16].copy_from_slice(&[10, 0, 0, 1]);
        let mut dst = [0u8; 16]; dst[12..16].copy_from_slice(&[10, 0, 0, 2]);
        FlowKey {
            spi,
            src_ip: src,
            dst_ip: dst,
        }
    }

    #[test]
    fn parses_esp_header() {
        let bytes = [0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01];
        let (rest, h) = parse_esp_header(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(h.spi, 42);
        assert_eq!(h.seq, 1);
    }

    #[test]
    fn short_esp_returns_err() {
        assert!(parse_esp_header(&[0u8; 7]).is_err());
    }

    #[test]
    fn emits_on_packet_count() {
        let acc = FlowAccumulator::new();
        let mut emitted = None;
        for i in 0..EMIT_PACKET_COUNT {
            emitted = acc.record_packet(
                key(1),
                "flow-1".to_string(),
                4,
                100,
                i as f64,
                i as u32,
                true,
                "ts".to_string(),
            );
        }
        let e = emitted.expect("should emit at 50 packets");
        assert_eq!(e.reason, EmitReason::PacketCount);
        assert_eq!(e.state.pkt_count, EMIT_PACKET_COUNT);
        assert_eq!(e.state.byte_count, 100 * EMIT_PACKET_COUNT);
        assert_eq!(e.state.outbound_pkts, EMIT_PACKET_COUNT);
        assert_eq!(e.state.inbound_pkts, 0);
        assert_eq!(acc.flows.len(), 1);
    }

    #[test]
    fn emits_on_timeout() {
        let acc = FlowAccumulator::new();
        acc.record_packet(key(2), "flow-2".to_string(), 4, 100, 0.0, 1, true, "ts".to_string());
        // No emission at 29s.
        assert!(acc.check_timeouts(29.0).is_empty());
        // Emission at >30s.
        let emitted = acc.check_timeouts(31.0);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].reason, EmitReason::Timeout);
        assert!(acc.flows.is_empty());
    }

    #[test]
    fn flush_all_on_eof() {
        let acc = FlowAccumulator::new();
        acc.record_packet(key(3), "flow-3".to_string(), 4, 100, 0.0, 1, true, "ts".to_string());
        acc.record_packet(key(4), "flow-4".to_string(), 4, 200, 0.0, 1, false, "ts".to_string());
        let emitted = acc.flush_all();
        assert_eq!(emitted.len(), 2);
        assert!(emitted.iter().all(|e| e.reason == EmitReason::Eof));
        assert!(acc.flows.is_empty());
    }

    #[test]
    fn tracks_inter_arrival_and_replay() {
        let acc = FlowAccumulator::new();
        acc.record_packet(key(5), "flow-5".to_string(), 4, 100, 0.0, 1, true, "ts".to_string());
        acc.record_packet(key(5), "flow-5".to_string(), 4, 100, 0.5, 2, true, "ts".to_string());
        acc.record_packet(key(5), "flow-5".to_string(), 4, 100, 1.0, 3, true, "ts".to_string());
        let state = acc.flows.get(&key(5)).unwrap();
        assert_eq!(state.inter_arrival_ms.len(), 2);
        assert!((state.inter_arrival_ms[0] - 500.0).abs() < 1e-6);
        assert_eq!(state.replay_seq_seen, vec![1, 2, 3]);
        assert!((state.duration_s() - 1.0).abs() < 1e-6);
    }

    #[test]
    fn replay_ring_bounded() {
        let mut state = FlowState::new("flow-6".to_string(), 6, "1.1.1.1".to_string(), "2.2.2.2".to_string(), 4, 0.0);
        for i in 0..(REPLAY_RING_SIZE + 10) as u32 {
            state.record(100, i as f64, i, true);
        }
        assert_eq!(state.replay_seq_seen.len(), REPLAY_RING_SIZE);
        assert_eq!(*state.replay_seq_seen.last().unwrap(), (REPLAY_RING_SIZE + 9) as u32);
    }
}
