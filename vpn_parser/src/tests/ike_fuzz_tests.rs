//! Fuzzing and edge-case boundary tests for IKEv1/IKEv2 parsers.
//!
//! Asserts zero panics on malformed, truncated, or hostile network inputs.

use crate::parser::ike::{exchange_type_name, parse_ike_header, IKE_HEADER_LEN};
use crate::parser::ikev1::{extract_v1_auth_method, parse_v1_sa_body};
use crate::parser::ikev2::walk_v2_payloads;

#[test]
fn test_truncated_ike_headers_never_panic() {
    // 0 to 27 bytes must all fail gracefully via nom::Err without panicking
    let full_dummy = [0x55u8; 32];
    for len in 0..IKE_HEADER_LEN {
        let truncated = &full_dummy[..len];
        assert!(
            parse_ike_header(truncated).is_err(),
            "Length {} should be rejected as truncated header",
            len
        );
    }
}

#[test]
fn test_valid_ikev1_header_fields() {
    let mut pkt = [0u8; 28];
    // Initiator SPI: 0x0102030405060708
    pkt[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    // Responder SPI: 0x090a0b0c0d0e0f10
    pkt[8..16].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
    pkt[16] = 1; // Next Payload: SA
    pkt[17] = 0x10; // Version: IKEv1 (Major 1, Minor 0)
    pkt[18] = 2; // Exchange Type: Main Mode
    pkt[19] = 0x00; // Flags: none
    pkt[20..24].copy_from_slice(&0u32.to_be_bytes()); // Message ID
    pkt[24..28].copy_from_slice(&28u32.to_be_bytes()); // Length: 28

    let (rem, hdr) = parse_ike_header(&pkt).expect("Should parse valid IKEv1 header");
    assert!(rem.is_empty());
    assert_eq!(hdr.initiator_spi, "0102030405060708");
    assert_eq!(hdr.responder_spi, "090a0b0c0d0e0f10");
    assert_eq!(hdr.major_version, 1);
    assert_eq!(hdr.exchange_type, 2);
    assert_eq!(exchange_type_name(1, 2), "MAIN");
}

#[test]
fn test_valid_ikev2_header_fields() {
    let mut pkt = [0u8; 28];
    pkt[0..8].copy_from_slice(&[0xaa; 8]);
    pkt[8..16].copy_from_slice(&[0x00; 8]); // Unset responder SPI on SA_INIT
    pkt[16] = 33; // Next Payload: SA
    pkt[17] = 0x20; // Version: IKEv2 (Major 2, Minor 0)
    pkt[18] = 34; // Exchange: IKE_SA_INIT
    pkt[19] = 0x08; // Flags: Initiator
    pkt[20..24].copy_from_slice(&0u32.to_be_bytes());
    pkt[24..28].copy_from_slice(&280u32.to_be_bytes()); // Length: 280

    let (rem, hdr) = parse_ike_header(&pkt).expect("Should parse valid IKEv2 header");
    assert!(rem.is_empty());
    assert_eq!(hdr.initiator_spi, "aaaaaaaaaaaaaaaa");
    assert_eq!(hdr.responder_spi, "0000000000000000");
    assert_eq!(hdr.major_version, 2);
    assert_eq!(hdr.exchange_type, 34);
    assert_eq!(exchange_type_name(2, 34), "IKE_SA_INIT");
}

#[test]
fn test_exchange_name_boundary_conditions() {
    assert_eq!(exchange_type_name(1, 4), "AGGRESSIVE");
    assert_eq!(exchange_type_name(1, 32), "QUICK");
    assert_eq!(exchange_type_name(1, 5), "INFORMATIONAL");
    assert_eq!(exchange_type_name(1, 255), "UNKNOWN");

    assert_eq!(exchange_type_name(2, 35), "IKE_AUTH");
    assert_eq!(exchange_type_name(2, 36), "CREATE_CHILD_SA");
    assert_eq!(exchange_type_name(2, 37), "INFORMATIONAL");
    assert_eq!(exchange_type_name(2, 99), "UNKNOWN");

    // Unknown protocol version
    assert_eq!(exchange_type_name(3, 34), "UNKNOWN");
}

#[test]
fn test_payload_chain_walk_empty_or_zero_next() {
    // Next payload 0 = no further payloads
    let dummy = [0u8; 10];
    let res = walk_v2_payloads(0, &dummy, 10);
    assert!(res.is_ok());
    let walk = res.unwrap();
    assert!(walk.notify_payloads.is_empty());
    assert!(walk.vendor_ids.is_empty());
    assert!(walk.proposals.is_empty());
}

#[test]
fn test_payload_chain_walk_truncated_header() {
    // Next payload says Notify (41), but only 2 bytes available (need 4 for generic header)
    let truncated = [0x00, 0x02];
    let res = walk_v2_payloads(41, &truncated, 2);
    assert!(res.is_ok());
    let walk = res.unwrap();
    assert!(walk.notify_payloads.is_empty());
}

#[test]
fn test_payload_chain_walk_invalid_length_zero() {
    // Generic payload header: next=0, critical=0, length=0 (illegal: min is 4)
    let bad_len_hdr = [0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44];
    let res = walk_v2_payloads(41, &bad_len_hdr, 8);
    // Must terminate loop rather than entering infinite zero-byte advance
    assert!(res.is_ok());
    let walk = res.unwrap();
    assert!(walk.notify_payloads.is_empty());
}

#[test]
fn test_v1_sa_payload_fuzzing() {
    let empty_buf = [];
    let empty_res = parse_v1_sa_body(&empty_buf).unwrap();
    assert_eq!(empty_res.1.len(), 0);

    let garbage = [0xff; 16];
    assert!(parse_v1_sa_body(&garbage).is_err());
    assert!(extract_v1_auth_method(&garbage).is_none());
}
