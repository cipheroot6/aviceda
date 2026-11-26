//! Stateful ESP and AH flow tracking, inter-arrival time and anti-replay tests.

use crate::parser::ah::parse_ah_header;
use crate::parser::esp::{parse_esp_header, EmitReason, FlowAccumulator, FlowKey};

#[test]
fn test_esp_header_parsing_valid() {
    let mut pkt = [0u8; 16];
    // SPI: 0x12345678 (Big-endian)
    pkt[0..4].copy_from_slice(&0x12345678u32.to_be_bytes());
    // Seq: 42
    pkt[4..8].copy_from_slice(&42u32.to_be_bytes());
    // Payload remainder: 8 bytes
    pkt[8..16].copy_from_slice(&[0xff; 8]);

    let (rem, hdr) =
        parse_esp_header(&pkt).expect("Valid 16-byte buffer must parse ESP header");
    assert_eq!(hdr.spi, 0x12345678);
    assert_eq!(hdr.seq, 42);
    assert_eq!(rem.len(), 8);
}

#[test]
fn test_esp_header_truncated_fails() {
    // 7 bytes is shorter than the 8-byte ESP minimum (4-byte SPI + 4-byte Seq)
    let short_buf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    assert!(parse_esp_header(&short_buf).is_err());
}

#[test]
fn test_flow_accumulator_packet_count_threshold() {
    let tracker = FlowAccumulator::new();
    let key = FlowKey {
        spi: 0xdeadbeef,
        src_ip: [0; 16],
        dst_ip: [0; 16],
    };

    // Feed 49 packets -> should not emit yet
    for seq in 1..50 {
        let emitted = tracker.record_packet(
            key.clone(),
            "flow-test".to_string(),
            4,
            128,
            seq as f64 * 0.02,
            seq,
            true,
            "2026-11-26T12:00:00Z".to_string(),
        );
        assert!(emitted.is_none(), "Must not emit before reaching 50 packets");
    }

    // Packet 50 reaches threshold -> triggers emission
    let emitted = tracker.record_packet(
        key.clone(),
        "flow-test".to_string(),
        4,
        128,
        1.0,
        50,
        true,
        "2026-11-26T12:00:00Z".to_string(),
    );
    assert!(emitted.is_some(), "50th packet must emit flow event");
    let flow = emitted.unwrap();
    assert_eq!(flow.state.pkt_count, 50);
    assert_eq!(flow.reason, EmitReason::PacketCount);
    assert_eq!(flow.reason.as_str(), "packet_count");
}

#[test]
fn test_flow_accumulator_sequence_tracking() {
    let tracker = FlowAccumulator::new();
    let key = FlowKey {
        spi: 0x99999999,
        src_ip: [1; 16],
        dst_ip: [2; 16],
    };

    // Record packets with identical sequence number
    for _ in 0..10 {
        tracker.record_packet(
            key.clone(),
            "replay-test".to_string(),
            4,
            256,
            100.0,
            1, // Constant sequence number
            true,
            "2026-11-26T12:00:00Z".to_string(),
        );
    }

    let flushed = tracker.flush_all();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].state.pkt_count, 10);
    assert_eq!(flushed[0].state.replay_seq_seen.len(), 10);
    assert!(flushed[0].state.replay_seq_seen.iter().all(|&s| s == 1));
}

#[test]
fn test_flow_accumulator_flush_on_eof() {
    let tracker = FlowAccumulator::new();
    let key1 = FlowKey {
        spi: 0x11111111,
        src_ip: [1; 16],
        dst_ip: [2; 16],
    };
    let key2 = FlowKey {
        spi: 0x22222222,
        src_ip: [3; 16],
        dst_ip: [4; 16],
    };

    tracker.record_packet(
        key1,
        "f1".to_string(),
        4,
        100,
        1.0,
        1,
        true,
        "ts".to_string(),
    );
    tracker.record_packet(
        key2,
        "f2".to_string(),
        4,
        200,
        1.1,
        1,
        false,
        "ts".to_string(),
    );

    let flushed = tracker.flush_all();
    assert_eq!(flushed.len(), 2, "flush_all must drain all active flows");
    // Verify tracker is empty now
    let flushed_again = tracker.flush_all();
    assert!(
        flushed_again.is_empty(),
        "Tracker must be empty after flush"
    );
}

#[test]
fn test_ah_header_parsing_valid() {
    let mut pkt = [0u8; 24];
    pkt[0] = 50; // Next Header: ESP
    pkt[1] = 4; // Payload Len: 4
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // Reserved
    pkt[4..8].copy_from_slice(&0xaabbccdd_u32.to_be_bytes()); // SPI
    pkt[8..12].copy_from_slice(&100u32.to_be_bytes()); // Sequence Number
                                                      // ICV (Integrity Check Value) 12 bytes
    pkt[12..24].copy_from_slice(&[0xee; 12]);

    let (rem, hdr) = parse_ah_header(&pkt).expect("Should parse valid AH header");
    assert_eq!(hdr.next_header, 50);
    assert_eq!(hdr.spi, 0xaabbccdd);
    assert_eq!(hdr.seq, 100);
    assert_eq!(rem.len(), 12, "Remaining bytes are ICV data");
}

#[test]
fn test_ah_header_short_buffer_rejected() {
    let short_ah = [0u8; 11]; // Less than 12-byte AH minimum
    assert!(parse_ah_header(&short_ah).is_err());
}
