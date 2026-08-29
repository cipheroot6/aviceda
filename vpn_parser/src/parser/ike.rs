//! Shared IKE header parsing (28 bytes, identical for IKEv1 and IKEv2) plus
//! the internal (non-pyclass) data structures used to build `IKESession`.
//!
//! Layout (RFC 2409 / RFC 7296):
//! ```text
//!  0               1               2               3
//!  0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |               Initiator SPI (8 bytes)                         |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |               Responder SPI (8 bytes)                         |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | Next Payload  |   Version     | Exchange Type |    Flags      |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        Message ID                             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                          Length                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//! Version: `MajorVer << 4 | MinorVer` — IKEv1 = `0x10`, IKEv2 = `0x20`.

use nom::bytes::complete::take;
use nom::number::complete::{be_u32, be_u8};
use nom::IResult;

pub const IKE_HEADER_LEN: usize = 28;

pub const VERSION_IKEV1: u8 = 0x10;
pub const VERSION_IKEV2: u8 = 0x20;

/// IKEv2 exchange types (RFC 7296).
pub const EXCH_V2_SA_INIT: u8 = 34;
pub const EXCH_V2_AUTH: u8 = 35;
pub const EXCH_V2_CHILD: u8 = 36;
pub const EXCH_V2_INFO: u8 = 37;

/// IKEv1 exchange types (RFC 2409).
pub const EXCH_V1_MAIN: u8 = 2;
pub const EXCH_V1_AGGRESSIVE: u8 = 4;
pub const EXCH_V1_INFO: u8 = 5;
pub const EXCH_V1_QUICK: u8 = 32;

/// Parsed IKE header fields.
#[derive(Debug, Clone)]
pub struct IKEHeader {
    pub initiator_spi: String,
    pub responder_spi: String,
    pub next_payload: u8,
    pub major_version: u8,
    pub minor_version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
    pub length: u32,
}

impl IKEHeader {
    /// IKE version number (1 or 2) derived from the version byte.
    pub fn ike_version(&self) -> u8 {
        self.major_version
    }
}

/// A single transform attribute within a proposal.
#[derive(Debug, Clone)]
pub struct TransformInternal {
    pub transform_type: String,
    pub id: u16,
    pub name: String,
    pub keylen: u16,
}

/// One offered cipher suite (SA → Proposal → Transforms).
#[derive(Debug, Clone)]
pub struct ProposalInternal {
    pub num: u8,
    pub protocol: String,
    pub transforms: Vec<TransformInternal>,
}

/// Parse the shared 28-byte IKE header. Returns `Err` on malformed input —
/// never panics.
pub fn parse_ike_header(input: &[u8]) -> IResult<&[u8], IKEHeader> {
    let (input, initiator_spi) = take(8usize)(input)?;
    let (input, responder_spi) = take(8usize)(input)?;
    let (input, next_payload) = be_u8(input)?;
    let (input, version_byte) = be_u8(input)?;
    let (input, exchange_type) = be_u8(input)?;
    let (input, flags) = be_u8(input)?;
    let (input, message_id) = be_u32(input)?;
    let (input, length) = be_u32(input)?;
    Ok((
        input,
        IKEHeader {
            initiator_spi: hex::encode(initiator_spi),
            responder_spi: hex::encode(responder_spi),
            next_payload,
            major_version: version_byte >> 4,
            minor_version: version_byte & 0x0F,
            exchange_type,
            flags,
            message_id,
            length,
        },
    ))
}

/// Map an exchange type to its human-readable name for a given IKE version.
pub fn exchange_type_name(ike_version: u8, exchange_type: u8) -> &'static str {
    match ike_version {
        2 => match exchange_type {
            EXCH_V2_SA_INIT => "IKE_SA_INIT",
            EXCH_V2_AUTH => "IKE_AUTH",
            EXCH_V2_CHILD => "CREATE_CHILD_SA",
            EXCH_V2_INFO => "INFORMATIONAL",
            _ => "UNKNOWN",
        },
        _ => match exchange_type {
            EXCH_V1_MAIN => "MAIN",
            EXCH_V1_AGGRESSIVE => "AGGRESSIVE",
            EXCH_V1_INFO => "INFORMATIONAL",
            EXCH_V1_QUICK => "QUICK",
            _ => "UNKNOWN",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> Vec<u8> {
        let mut h = vec![0u8; 28];
        // initiator SPI = 0x0102030405060708
        h[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // responder SPI = 0x1112131415161718
        h[8..16].copy_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        h[16] = 0x01; // next payload = SA
        h[17] = 0x20; // version = IKEv2
        h[18] = 34; // exchange = IKE_SA_INIT
        h[19] = 0x08; // flags = initiator
        h[20..24].copy_from_slice(&[0, 0, 0, 1]); // message id = 1
        h[24..28].copy_from_slice(&[0, 0, 0, 28]); // length = 28
        h
    }

    #[test]
    fn parses_valid_header() {
        let sample = sample_header();
        let (rest, h) = parse_ike_header(&sample).unwrap();
        assert!(rest.is_empty());
        assert_eq!(h.initiator_spi, "0102030405060708");
        assert_eq!(h.responder_spi, "1112131415161718");
        assert_eq!(h.next_payload, 0x01);
        assert_eq!(h.major_version, 2);
        assert_eq!(h.minor_version, 0);
        assert_eq!(h.ike_version(), 2);
        assert_eq!(h.exchange_type, 34);
        assert_eq!(h.flags, 0x08);
        assert_eq!(h.message_id, 1);
        assert_eq!(h.length, 28);
    }

    #[test]
    fn short_input_returns_err() {
        assert!(parse_ike_header(&[0u8; 27]).is_err());
        assert!(parse_ike_header(&[]).is_err());
    }

    #[test]
    fn exchange_names() {
        assert_eq!(exchange_type_name(2, 34), "IKE_SA_INIT");
        assert_eq!(exchange_type_name(2, 35), "IKE_AUTH");
        assert_eq!(exchange_type_name(2, 36), "CREATE_CHILD_SA");
        assert_eq!(exchange_type_name(2, 37), "INFORMATIONAL");
        assert_eq!(exchange_type_name(1, 2), "MAIN");
        assert_eq!(exchange_type_name(1, 4), "AGGRESSIVE");
        assert_eq!(exchange_type_name(1, 5), "INFORMATIONAL");
        assert_eq!(exchange_type_name(1, 32), "QUICK");
        assert_eq!(exchange_type_name(1, 99), "UNKNOWN");
    }
}
