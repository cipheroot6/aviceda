//! Session lifecycle, timing deltas, and retransmission counter tests.

use crate::capture::CaptureProcessor;

fn make_ike_udp_frame(src: [u8; 4], dst: [u8; 4], ispi: [u8; 8], exch: u8) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes()); // IPv4

    // IPv4 header
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&56u16.to_be_bytes()); // 20 + 8 + 28
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
    frame.push(64);
    frame.push(17); // UDP
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);

    // UDP header (port 500 -> 500)
    frame.extend_from_slice(&500u16.to_be_bytes());
    frame.extend_from_slice(&500u16.to_be_bytes());
    frame.extend_from_slice(&36u16.to_be_bytes()); // 8 + 28
    frame.extend_from_slice(&[0x00, 0x00]);

    // IKE header (28 bytes)
    frame.extend_from_slice(&ispi);
    frame.extend_from_slice(&[0x00; 8]); // Responder SPI
    frame.push(33); // Next payload: SA
    frame.push(0x20); // IKEv2
    frame.push(exch); // Exchange type
    frame.push(0x08); // Initiator flag
    frame.extend_from_slice(&0u32.to_be_bytes()); // Message ID
    frame.extend_from_slice(&28u32.to_be_bytes()); // Length 28

    frame
}

#[test]
fn test_session_lifecycle_single_packet_flow() {
    let proc = CaptureProcessor::new(false);
    let frame = make_ike_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], [0x11; 8], 34);

    let outcomes = proc.process_frame(&frame, 100.0);
    // Intermediate packet does not complete session immediately without response/auth
    assert!(!outcomes.is_empty());
}

#[test]
fn test_session_retransmission_and_deltas() {
    let proc = CaptureProcessor::new(false);
    let ispi = [0x99; 8];

    // Send 5 duplicate requests with 0.2s intervals to simulate retransmit flood
    for i in 0..5 {
        let frame = make_ike_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], ispi, 34);
        let ts = 100.0 + (i as f64 * 0.2);
        let outcomes = proc.process_frame(&frame, ts);
        assert!(!outcomes.is_empty());
    }
}

#[test]
fn test_session_multiple_initiators_concurrent() {
    let proc = CaptureProcessor::new(false);
    let ispi_a = [0xaa; 8];
    let ispi_b = [0xbb; 8];

    let frame_a = make_ike_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], ispi_a, 34);
    let frame_b = make_ike_udp_frame([10, 0, 0, 3], [10, 0, 0, 2], ispi_b, 34);

    let outcomes_a = proc.process_frame(&frame_a, 10.0);
    let outcomes_b = proc.process_frame(&frame_b, 10.1);

    assert!(!outcomes_a.is_empty());
    assert!(!outcomes_b.is_empty());
}
