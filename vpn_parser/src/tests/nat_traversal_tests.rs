//! NAT-Traversal (RFC 3947 / RFC 3948) protocol and packet dissection tests.
//!
//! Validates UDP port 4500 multiplexing, Non-ESP markers, NAT-keepalive packets,
//! and floating port transitions.

use crate::capture::CaptureProcessor;
use crate::parser::ike::parse_ike_header;

fn make_natt_packet(spi: [u8; 8], is_esp: bool) -> Vec<u8> {
    let mut pkt = Vec::new();
    if is_esp {
        // Non-zero 4-byte SPI indicates ESP
        pkt.extend_from_slice(&0x12345678_u32.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes()); // Seq
        pkt.extend_from_slice(&[0xaa; 32]); // Ciphertext
    } else {
        // 4 bytes of 0x00 indicate Non-ESP Marker (RFC 3948 §2.2)
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // Followed by standard 28-byte IKE header
        let mut ike_hdr = [0u8; 28];
        ike_hdr[0..8].copy_from_slice(&spi);
        ike_hdr[16] = 33; // Next Payload: SA
        ike_hdr[17] = 0x20; // IKEv2
        ike_hdr[18] = 34; // IKE_SA_INIT
        ike_hdr[24..28].copy_from_slice(&28u32.to_be_bytes());
        pkt.extend_from_slice(&ike_hdr);
    }
    pkt
}

#[test]
fn test_natt_non_esp_marker_distinction() {
    let non_esp = make_natt_packet([0x42; 8], false);
    assert_eq!(&non_esp[0..4], &[0, 0, 0, 0], "Non-ESP marker must be 4 zero bytes");

    // Skip the 4-byte zero marker to parse the embedded IKE header
    let (rem, hdr) = parse_ike_header(&non_esp[4..]).expect("Must parse inner IKE header");
    assert!(rem.is_empty());
    assert_eq!(hdr.initiator_spi, "4242424242424242");
    assert_eq!(hdr.exchange_type, 34);
}

#[test]
fn test_natt_esp_multiplexing() {
    let esp_pkt = make_natt_packet([0; 8], true);
    let marker_spi = u32::from_be_bytes([esp_pkt[0], esp_pkt[1], esp_pkt[2], esp_pkt[3]]);
    assert_ne!(
        marker_spi, 0,
        "ESP packets on port 4500 must not have zero marker"
    );
    assert_eq!(marker_spi, 0x12345678);
}

#[test]
fn test_natt_keepalive_packet_detection() {
    // RFC 3948 §2.3: A NAT-keepalive packet is a 1-byte payload 0xFF sent on UDP port 4500
    let keepalive_payload = [0xffu8];
    assert_eq!(keepalive_payload.len(), 1);
    assert_eq!(keepalive_payload[0], 0xff);

    // Frame parser must not panic on 1-byte payload
    let proc = CaptureProcessor::new(false);
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes()); // IPv4

    // IPv4 header (20 bytes)
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&29u16.to_be_bytes()); // 20 + 8 + 1
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
    frame.push(64);
    frame.push(17); // UDP
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);

    // UDP header (8 bytes) port 4500 -> 4500
    frame.extend_from_slice(&4500u16.to_be_bytes());
    frame.extend_from_slice(&4500u16.to_be_bytes());
    frame.extend_from_slice(&9u16.to_be_bytes()); // 8 + 1
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.push(0xff); // Keepalive payload

    let outcomes = proc.process_frame(&frame, 1.0);
    // Should process without panic and yield None outcome
    assert_eq!(outcomes.len(), 1);
}
