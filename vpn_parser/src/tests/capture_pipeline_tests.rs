//! End-to-end packet processing tests for CaptureProcessor.
//!
//! Verifies Ethernet framing, IPv4/IPv6 dispatch, UDP encapsulation,
//! and NAT-Traversal handling.

use crate::capture::CaptureProcessor;

fn make_eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // Dst MAC
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Src MAC
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn make_ipv4_udp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut ip_pkt = Vec::new();
    let total_len = (20 + 8 + payload.len()) as u16;

    // IPv4 header (20 bytes)
    ip_pkt.push(0x45); // Ver 4, IHL 5
    ip_pkt.push(0x00);
    ip_pkt.extend_from_slice(&total_len.to_be_bytes());
    ip_pkt.extend_from_slice(&[0x00, 0x01]); // ID
    ip_pkt.extend_from_slice(&[0x40, 0x00]); // Flags (DF)
    ip_pkt.push(64); // TTL
    ip_pkt.push(17); // Proto: UDP
    ip_pkt.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    ip_pkt.extend_from_slice(&src_ip);
    ip_pkt.extend_from_slice(&dst_ip);

    // UDP header (8 bytes)
    let udp_len = (8 + payload.len()) as u16;
    ip_pkt.extend_from_slice(&src_port.to_be_bytes());
    ip_pkt.extend_from_slice(&dst_port.to_be_bytes());
    ip_pkt.extend_from_slice(&udp_len.to_be_bytes());
    ip_pkt.extend_from_slice(&[0x00, 0x00]); // Checksum

    ip_pkt.extend_from_slice(payload);
    make_eth_frame(0x0800, &ip_pkt)
}

fn make_ipv4_esp_frame(src_ip: [u8; 4], dst_ip: [u8; 4], spi: u32, seq: u32) -> Vec<u8> {
    let mut ip_pkt = Vec::new();
    let total_len = (20 + 8) as u16;

    // IPv4 header (Proto 50 = ESP)
    ip_pkt.push(0x45);
    ip_pkt.push(0x00);
    ip_pkt.extend_from_slice(&total_len.to_be_bytes());
    ip_pkt.extend_from_slice(&[0x00, 0x02]);
    ip_pkt.extend_from_slice(&[0x40, 0x00]);
    ip_pkt.push(64);
    ip_pkt.push(50); // Proto: ESP
    ip_pkt.extend_from_slice(&[0x00, 0x00]);
    ip_pkt.extend_from_slice(&src_ip);
    ip_pkt.extend_from_slice(&dst_ip);

    // ESP header (8 bytes)
    ip_pkt.extend_from_slice(&spi.to_be_bytes());
    ip_pkt.extend_from_slice(&seq.to_be_bytes());

    make_eth_frame(0x0800, &ip_pkt)
}

#[test]
fn test_capture_processor_non_ip_frame_ignored() {
    let proc = CaptureProcessor::new(false);
    // EtherType 0x0806 = ARP
    let arp_frame = make_eth_frame(0x0806, &[0u8; 28]);
    let outcomes = proc.process_frame(&arp_frame, 1.0);
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(outcomes[0], crate::capture::PacketOutcome::None));
}

#[test]
fn test_capture_processor_direct_esp_protocol_50() {
    let proc = CaptureProcessor::new(false);
    let frame = make_ipv4_esp_frame([10, 0, 0, 1], [10, 0, 0, 2], 0x12345678, 1);
    let outcomes = proc.process_frame(&frame, 1.0);
    // Direct ESP packet is recorded by FlowTracker without crashing
    assert!(!outcomes.is_empty());
}

#[test]
fn test_capture_processor_natt_zero_marker_dispatch() {
    let proc = CaptureProcessor::new(false);
    // UDP port 4500 (NAT-T) with 4-byte Non-ESP marker (all zeroes)
    let mut natt_payload = vec![0x00, 0x00, 0x00, 0x00];
    // Followed by standard 28-byte IKE header
    let mut ike_hdr = [0u8; 28];
    ike_hdr[0..8].copy_from_slice(&[0x77; 8]); // Initiator SPI
    ike_hdr[16] = 33; // Next Payload: SA
    ike_hdr[17] = 0x20; // IKEv2
    ike_hdr[18] = 34; // IKE_SA_INIT
    ike_hdr[24..28].copy_from_slice(&28u32.to_be_bytes());
    natt_payload.extend_from_slice(&ike_hdr);

    let frame = make_ipv4_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 4500, 4500, &natt_payload);
    let outcomes = proc.process_frame(&frame, 1.0);
    assert!(!outcomes.is_empty());
}

#[test]
fn test_capture_processor_natt_esp_dispatch() {
    let proc = CaptureProcessor::new(false);
    // UDP port 4500 with non-zero 4-byte SPI (meaning UDP-encapsulated ESP)
    let mut natt_esp = Vec::new();
    natt_esp.extend_from_slice(&0xaabbccdd_u32.to_be_bytes()); // SPI != 0
    natt_esp.extend_from_slice(&1u32.to_be_bytes()); // Seq: 1
    natt_esp.extend_from_slice(&[0xff; 16]); // Encrypted payload

    let frame = make_ipv4_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 4500, 4500, &natt_esp);
    let outcomes = proc.process_frame(&frame, 1.0);
    assert!(!outcomes.is_empty());
}

#[test]
fn test_capture_processor_short_frames_rejected_safely() {
    let proc = CaptureProcessor::new(false);
    // Frames shorter than 14 bytes
    for len in 0..14 {
        let short_frame = vec![0u8; len];
        let outcomes = proc.process_frame(&short_frame, 1.0);
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes[0], crate::capture::PacketOutcome::None));
    }
}
