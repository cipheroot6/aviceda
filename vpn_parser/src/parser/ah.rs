//! AH (RFC 4302) header parsing and sequence number extraction.
//!
//! Layout:
//! ```text
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | Next Header   | Payload Len   |            RESERVED           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |               Security Parameters Index (SPI)                 |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                     Sequence Number                           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |              Integrity Check Value (variable)                  |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//! Next Header reveals the inner protocol — metadata exposure (R19).

use nom::number::complete::{be_u16, be_u32, be_u8};
use nom::IResult;

/// Parsed AH header.
#[derive(Debug, Clone)]
pub struct AHHeader {
    #[allow(dead_code)]
    pub next_header: u8,
    pub spi: u32,
    pub seq: u32,
}

/// Parse the 12-byte AH header. Returns `Err` on malformed input.
pub fn parse_ah_header(input: &[u8]) -> IResult<&[u8], AHHeader> {
    let (input, next_header) = be_u8(input)?;
    let (input, _payload_len) = be_u8(input)?;
    let (input, _reserved) = be_u16(input)?;
    let (input, spi) = be_u32(input)?;
    let (input, seq) = be_u32(input)?;
    Ok((
        input,
        AHHeader {
            next_header,
            spi,
            seq,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ah_header() {
        let bytes = [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x07];
        let (rest, h) = parse_ah_header(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(h.next_header, 0x04);
        assert_eq!(h.spi, 42);
        assert_eq!(h.seq, 7);
    }

    #[test]
    fn short_ah_returns_err() {
        assert!(parse_ah_header(&[0u8; 11]).is_err());
    }
}
