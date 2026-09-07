//! IKEv2 (RFC 7296) payload chain parser.
//!
//! Walks the generic payload header chain (next-payload linked list) and
//! extracts SA proposals/transforms (with key-length attributes), Notify
//! payloads, ID payloads, VendorID payloads, and fragmentation markers.
//!
//! All parsers return `Err` on malformed input — never panic.

use nom::bytes::complete::take;
use nom::number::complete::{be_u16, be_u8};
use nom::IResult;

use super::ike::{IKE_HEADER_LEN, ProposalInternal, TransformInternal};
use super::transforms::{lookup_name, transform_type_name};

/// Generic payload header (RFC 7296 §3.2): next payload (1), critical (1),
/// length (2).
#[derive(Debug, Clone)]
struct PayloadHeader {
    next_payload: u8,
    length: u16,
}

fn parse_payload_header(input: &[u8]) -> IResult<&[u8], PayloadHeader> {
    let (input, next_payload) = be_u8(input)?;
    let (input, _critical) = be_u8(input)?;
    let (input, length) = be_u16(input)?;
    Ok((input, PayloadHeader { next_payload, length }))
}

/// IKEv2 payload type numbers (RFC 7296 §3.2).
const PAYLOAD_SA: u8 = 33;
const PAYLOAD_NOTIFY: u8 = 41;
const PAYLOAD_ID_INIT: u8 = 35;
const PAYLOAD_ID_RESP: u8 = 36;
const PAYLOAD_VENDOR_ID: u8 = 43;
const PAYLOAD_FRAGMENT: u8 = 46;

/// Notify message type for SA_LIFETIME (RFC 7296 §3.10.1).
const NOTIFY_SA_LIFETIME: u16 = 16384;

/// Key-length attribute type (RFC 7296 §3.3.5).
const ATTR_KEY_LENGTH: u16 = 14;

/// Result of walking an IKEv2 payload chain.
#[derive(Debug, Default, Clone)]
pub struct V2WalkResult {
    pub proposals: Vec<ProposalInternal>,
    pub notify_payloads: Vec<String>,
    pub vendor_ids: Vec<String>,
    pub sa_lifetime_seconds: Option<u32>,
    pub id_payload: Option<String>,
    pub has_identity: bool,
    pub has_fragmentation: bool,
    pub has_nat_t_vendor: bool,
}

/// Parse a single IKEv2 transform (RFC 7296 §3.3.2).
///
/// Transform substructure: last-substruct (1), reserved (1), length (2),
/// type (1), reserved (1), id (2), then attributes within `length - 8`
/// bytes. A key-length attribute (type 14) may follow, encoded TLV with
/// the A bit set (RFC 7296 §3.3.5).
fn parse_transform(input: &[u8]) -> IResult<&[u8], TransformInternal> {
    let (input, _last_substruc) = be_u8(input)?;
    let (input, _reserved) = be_u8(input)?;
    let (input, transform_len) = be_u16(input)?;
    if transform_len < 8 {
        return Err(nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    let (input, ttype) = be_u8(input)?;
    let (input, _reserved) = be_u8(input)?;
    let (input, id) = be_u16(input)?;

    let attr_area = transform_len as usize - 8;
    let (input, attrs) = take(attr_area)(input)?;

    let mut keylen: u16 = 0;
    let mut rest = attrs;
    // Walk attributes: 16-bit header with the A bit (bit 15). A=1 → TLV
    // (2-byte length + value); A=0 → TV (2-byte inline value).
    while !rest.is_empty() {
        let (r, header) = be_u16(rest)?;
        let attr_type = header & 0x7FFF;
        if header & 0x8000 != 0 {
            let (r, attr_len) = be_u16(r)?;
            if attr_len as usize > r.len() {
                return Err(nom::Err::Error(nom::error::Error::new(
                    rest,
                    nom::error::ErrorKind::TooLarge,
                )));
            }
            let (r, value) = take(attr_len as usize)(r)?;
            if attr_type == ATTR_KEY_LENGTH && value.len() >= 2 {
                keylen = u16::from_be_bytes([value[0], value[1]]);
            }
            rest = r;
        } else {
            let (r, value) = be_u16(r)?;
            if attr_type == ATTR_KEY_LENGTH {
                keylen = value;
            }
            rest = r;
        }
    }

    Ok((
        input,
        TransformInternal {
            transform_type: transform_type_name(ttype).to_string(),
            id,
            name: lookup_name(ttype, id).to_string(),
            keylen,
        },
    ))
}

/// Parse a single IKEv2 proposal (RFC 7296 §3.3.1).
///
/// Proposal substructure: last-substruct (1), reserved (1), length (2),
/// proposal num (1), protocol id (1), SPI size (1), num transforms (1),
/// SPI (variable), then transforms within `length - 8 - spi_size` bytes.
fn parse_proposal(input: &[u8]) -> IResult<&[u8], ProposalInternal> {
    let (input, _last_substruc) = be_u8(input)?;
    let (input, _reserved) = be_u8(input)?;
    let (input, proposal_len) = be_u16(input)?;
    if proposal_len < 8 {
        return Err(nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    let (input, num) = be_u8(input)?;
    let (input, protocol_id) = be_u8(input)?;
    let (input, spi_size) = be_u8(input)?;
    let (input, num_transforms) = be_u8(input)?;
    if proposal_len < 8 + spi_size as u16 {
        return Err(nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    let (input, _spi) = take(spi_size as usize)(input)?;

    let protocol = match protocol_id {
        1 => "IKE".to_string(),
        2 => "AH".to_string(),
        3 => "ESP".to_string(),
        _ => format!("PROTO-{}", protocol_id),
    };

    let transform_area = proposal_len as usize - 8 - spi_size as usize;
    let (input, transforms_bytes) = take(transform_area)(input)?;

    let mut transforms = Vec::with_capacity(num_transforms as usize);
    let mut rest = transforms_bytes;
    for _ in 0..num_transforms {
        let (r, t) = parse_transform(rest)?;
        transforms.push(t);
        rest = r;
    }

    Ok((
        input,
        ProposalInternal {
            num,
            protocol,
            transforms,
        },
    ))
}

/// Parse an SA payload body (after the generic payload header): proposal
/// substructures until the SA payload's declared length is consumed.
fn parse_sa_body(input: &[u8], sa_len: u16) -> IResult<&[u8], Vec<ProposalInternal>> {
    let body_len = sa_len as usize - 4; // minus the 4-byte generic header
    let (_remaining, body) = take(body_len)(input)?;
    let mut proposals = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (r, p) = parse_proposal(rest)?;
        proposals.push(p);
        rest = r;
    }
    Ok((input, proposals))
}

/// Parse a Notify payload body: protocol id (1), spi size (1), notify type
/// (2), SPI, then notification data.
fn parse_notify(input: &[u8]) -> IResult<&[u8], (u16, Vec<u8>)> {
    let (input, _protocol_id) = be_u8(input)?;
    let (input, spi_size) = be_u8(input)?;
    let (input, notify_type) = be_u16(input)?;
    let (input, _spi) = take(spi_size as usize)(input)?;
    let (input, data) = take(input.len())(input)?;
    Ok((input, (notify_type, data.to_vec())))
}

/// Walk an IKEv2 payload chain starting at `next_payload` with the given
/// total message length. Returns the extracted metadata.
pub fn walk_v2_payloads(
    next_payload: u8,
    body: &[u8],
    total_len: u32,
) -> Result<V2WalkResult, nom::Err<nom::error::Error<&[u8]>>> {
    let mut result = V2WalkResult::default();
    let mut current = next_payload;
    let mut rest = body;
    // Bound the walk by the declared message length (minus the 28-byte header).
    let mut remaining = total_len.saturating_sub(IKE_HEADER_LEN as u32) as usize;
    if remaining > rest.len() {
        remaining = rest.len();
    }
    let mut consumed = 0usize;

    while current != 0 && consumed < remaining {
        let (r, ph) = parse_payload_header(rest)?;
        let payload_len = ph.length as usize;
        if payload_len < 4 || payload_len > r.len() + 4 {
            return Err(nom::Err::Error(nom::error::Error::new(
                rest,
                nom::error::ErrorKind::TooLarge,
            )));
        }
        let (after, payload_body) = take(payload_len - 4)(r)?;

        match current {
            PAYLOAD_SA => {
                let (_, proposals) = parse_sa_body(payload_body, ph.length)?;
                result.proposals.extend(proposals);
            }
            PAYLOAD_NOTIFY => {
                if let Ok((_, (ntype, data))) = parse_notify(payload_body) {
                    if ntype == NOTIFY_SA_LIFETIME && data.len() >= 4 {
                        result.sa_lifetime_seconds =
                            Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
                    }
                    if ntype == 16430 { // IKEV2_FRAGMENTATION_SUPPORTED
                        result.has_fragmentation = true;
                    }
                    result.notify_payloads.push(format!("notify:{}", ntype));
                }
            }
            PAYLOAD_ID_INIT | PAYLOAD_ID_RESP => {
                result.has_identity = true;
                if payload_body.len() > 4 {
                    if let Ok(id_str) = std::str::from_utf8(&payload_body[4..]) {
                        result.id_payload = Some(id_str.to_string());
                    }
                }
            }
            PAYLOAD_VENDOR_ID => {
                let hex_str = hex::encode(payload_body);
                result.vendor_ids.push(hex_str);
                // RFC 3947 NAT-T vendor ID (well-known magic cookie).
                if payload_body.starts_with(&[
                    0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45,
                ]) {
                    result.has_nat_t_vendor = true;
                }
            }
            PAYLOAD_FRAGMENT => {
                result.has_fragmentation = true;
            }
            _ => {}
        }

        current = ph.next_payload;
        rest = after;
        consumed += payload_len;
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::transforms::{TYPE_DH, TYPE_ENCR};

    /// Build a minimal IKEv2 SA payload with one proposal containing an
    /// ENCR AES-GCM (id 18, keylen 256) and a DH group 19 transform, using
    /// RFC 7296 substructure headers.
    fn build_sa_payload() -> Vec<u8> {
        // Transform 1: ENCR, id 18, keylen attr 256 (TLV, A bit set).
        let mut t1 = vec![3, 0, 0, 14]; // last-substruct 3, reserved, length
        t1.extend_from_slice(&[TYPE_ENCR, 0, 0, 18]);
        t1.extend_from_slice(&[0x80, 0x0E, 0, 2, 1, 0]); // keylen attr type 14, len 2, value 256
        // Transform 2: DH, id 19.
        let mut t2 = vec![3, 0, 0, 8];
        t2.extend_from_slice(&[TYPE_DH, 0, 0, 19]);
        // Proposal: last-substruct 2, reserved, length, num 1, proto IKE(1),
        // spi size 0, num transforms 2.
        let mut proposal = vec![2, 0];
        proposal.extend_from_slice(&((8 + t1.len() + t2.len()) as u16).to_be_bytes());
        proposal.extend_from_slice(&[1, 1, 0, 2]);
        proposal.extend_from_slice(&t1);
        proposal.extend_from_slice(&t2);
        // SA payload: generic header (next=0, crit=0, len) + proposal.
        let sa_len = 4 + proposal.len();
        let mut sa = vec![0, 0];
        sa.extend_from_slice(&(sa_len as u16).to_be_bytes());
        sa.extend_from_slice(&proposal);
        sa
    }

    #[test]
    fn parses_sa_proposal_transforms() {
        let sa = build_sa_payload();
        let (_, proposals) = parse_sa_body(&sa[4..], sa.len() as u16).unwrap();
        assert_eq!(proposals.len(), 1);
        let p = &proposals[0];
        assert_eq!(p.num, 1);
        assert_eq!(p.protocol, "IKE");
        assert_eq!(p.transforms.len(), 2);
        assert_eq!(p.transforms[0].transform_type, "ENCR");
        assert_eq!(p.transforms[0].id, 18);
        assert_eq!(p.transforms[0].name, "AES-GCM-16");
        assert_eq!(p.transforms[0].keylen, 256);
        assert_eq!(p.transforms[1].transform_type, "DH");
        assert_eq!(p.transforms[1].id, 19);
        assert_eq!(p.transforms[1].name, "ECP-256");
    }

    #[test]
    fn parses_tv_keylen_attribute() {
        // A transform with the key-length attribute in TV (A=0) format:
        // bare type 14 word followed by the 2-byte inline value.
        let mut t = vec![3, 0, 0, 12]; // last-substruct 3, length 12
        t.extend_from_slice(&[TYPE_ENCR, 0, 0, 12]); // AES-CBC
        t.extend_from_slice(&[0, 14, 0, 128]); // TV keylen = 128
        let (_, tr) = parse_transform(&t).unwrap();
        assert_eq!(tr.transform_type, "ENCR");
        assert_eq!(tr.id, 12);
        assert_eq!(tr.keylen, 128);
    }

    #[test]
    fn malformed_transform_returns_err() {
        // Truncated transform: only 2 bytes.
        let bad = vec![TYPE_ENCR, 0];
        assert!(parse_transform(&bad).is_err());
    }

    #[test]
    fn malformed_sa_returns_err() {
        // SA body shorter than declared length.
        let sa = build_sa_payload();
        let truncated = &sa[..sa.len() - 3];
        assert!(parse_sa_body(truncated, sa.len() as u16).is_err());
    }

    #[test]
    fn walk_extracts_notify_and_vendor() {
        // Build a message with a Notify (SA_LIFETIME) and a VendorID payload.
        let mut notify_body = vec![0, 0]; // protocol id 0, spi size 0
        notify_body.extend_from_slice(&NOTIFY_SA_LIFETIME.to_be_bytes());
        notify_body.extend_from_slice(&[0x00, 0x01, 0x51, 0x80]); // lifetime = 86400
        let notify_len = 4 + notify_body.len();
        let mut notify = vec![PAYLOAD_VENDOR_ID, 0];
        notify.extend_from_slice(&(notify_len as u16).to_be_bytes());
        notify.extend_from_slice(&notify_body);

        let vendor_body = vec![0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0xaa, 0xbb];
        let vendor_len = 4 + vendor_body.len();
        let mut vendor = vec![0, 0];
        vendor.extend_from_slice(&(vendor_len as u16).to_be_bytes());
        vendor.extend_from_slice(&vendor_body);

        let mut msg = notify.clone();
        msg.extend_from_slice(&vendor);
        let total_len = 28 + msg.len() as u32;

        let res = walk_v2_payloads(PAYLOAD_NOTIFY, &msg, total_len).unwrap();
        assert_eq!(res.sa_lifetime_seconds, Some(86400));
        assert_eq!(res.notify_payloads.len(), 1);
        assert_eq!(res.vendor_ids.len(), 1);
        assert!(res.has_nat_t_vendor);
    }

    #[test]
    fn walk_handles_truncated_chain() {
        // next_payload points at a payload but body is empty → Err, not panic.
        let res = walk_v2_payloads(PAYLOAD_SA, &[], 28);
        assert!(res.is_err() || res.unwrap().proposals.is_empty());
    }
}
