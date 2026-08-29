//! IKEv1 (RFC 2408 / RFC 2409) SA payload parsing.
//!
//! The IKEv1 SA payload body is: DOI (4) + Situation (4) followed by one or
//! more Proposal substructures (RFC 2408 §3.4), each carrying Transform
//! substructures (RFC 2408 §3.5). For an ISAKMP SA (protocol id 1) the
//! Transform-ID field of each transform IS the authentication method
//! (RFC 2409 §5.4); the SA attributes inside the transform encode the
//! cipher suite (ENCR/HASH/GROUP/KEYLEN). Attributes use a 16-bit header:
//! bit 15 = T (1 = TLV length+value, 0 = inline 16-bit value), bits 14-0 =
//! attribute type.
//!
//! All parsers return `Err` on malformed input — never panic.

use nom::bytes::complete::take;
use nom::number::complete::{be_u16, be_u32, be_u8};
use nom::IResult;

use super::ike::{ProposalInternal, TransformInternal};
use super::transforms::{lookup_name, transform_type_name, TYPE_DH, TYPE_ENCR, TYPE_INTEG};

/// IKEv1 SA attribute types (RFC 2409 §3.3.5).
const ATTR_ENCR: u16 = 1;
const ATTR_HASH: u16 = 2;
const ATTR_GROUP: u16 = 4;
const ATTR_KEYLEN: u16 = 11;

/// IKEv1 auth method IDs → labels (RFC 2409 §5.4).
fn auth_method_name(id: u16) -> String {
    match id {
        1 => "PSK".to_string(),
        2 => "DSS".to_string(),
        3 => "RSA_SIG".to_string(),
        5 => "RSA_ENC".to_string(),
        6 => "RSA_REENC".to_string(),
        64221 => "XAUTH".to_string(),
        _ => format!("AUTH-{}", id),
    }
}

/// Parse a single IKEv1 SA attribute (RFC 2408 §3.3.3): 16-bit header with
/// T bit; returns the attribute type and raw value bytes.
fn parse_attribute(input: &[u8]) -> IResult<&[u8], (u16, Vec<u8>)> {
    let (input, header) = be_u16(input)?;
    let t_bit = header & 0x8000 != 0;
    let attr_type = header & 0x7FFF;
    if t_bit {
        let (input, len) = be_u16(input)?;
        let (input, value) = take(len as usize)(input)?;
        Ok((input, (attr_type, value.to_vec())))
    } else {
        let (input, value) = be_u16(input)?;
        Ok((input, (attr_type, value.to_be_bytes().to_vec())))
    }
}

/// Parse one IKEv1 transform substructure (RFC 2408 §3.5): header
/// (last-substruct, reserved, length) + transform # + transform-ID +
/// reserved(2) + attributes within `length - 8` bytes. For ISAKMP proposals
/// the transform-ID is the auth method, surfaced as an "AUTH" transform.
fn parse_transform(input: &[u8], is_ike: bool) -> IResult<&[u8], Vec<TransformInternal>> {
    let (input, _last_substruc) = be_u8(input)?;
    let (input, _reserved) = be_u8(input)?;
    let (input, transform_len) = be_u16(input)?;
    if transform_len < 8 {
        return Err(nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::TooLarge,
        )));
    }
    let (input, _transform_num) = be_u8(input)?;
    let (input, transform_id) = be_u8(input)?;
    let (input, _reserved) = be_u16(input)?;

    let attr_area = transform_len as usize - 8;
    let (input, attrs) = take(attr_area)(input)?;

    let mut transforms: Vec<TransformInternal> = Vec::new();
    let mut keylen: u16 = 0;
    let mut rest = attrs;
    while !rest.is_empty() {
        let (r, (attr_type, value)) = parse_attribute(rest)?;
        if value.len() >= 2 {
            let id = u16::from_be_bytes([value[0], value[1]]);
            let t = match attr_type {
                ATTR_ENCR => Some((transform_type_name(TYPE_ENCR).to_string(), id, lookup_name(TYPE_ENCR, id).to_string())),
                ATTR_HASH => Some((transform_type_name(TYPE_INTEG).to_string(), id, lookup_name(TYPE_INTEG, id).to_string())),
                ATTR_GROUP => Some((transform_type_name(TYPE_DH).to_string(), id, lookup_name(TYPE_DH, id).to_string())),
                _ => None,
            };
            if let Some((ttype, tid, name)) = t {
                transforms.push(TransformInternal {
                    transform_type: ttype,
                    id: tid,
                    name,
                    keylen: 0,
                });
            }
            if attr_type == ATTR_KEYLEN {
                keylen = id;
            }
        }
        rest = r;
    }

    if keylen > 0 {
        for t in transforms.iter_mut() {
            if t.transform_type == "ENCR" {
                t.keylen = keylen;
            }
        }
    }

    if is_ike {
        transforms.push(TransformInternal {
            transform_type: "AUTH".to_string(),
            id: transform_id as u16,
            name: auth_method_name(transform_id as u16),
            keylen: 0,
        });
    }

    Ok((input, transforms))
}

/// Parse one IKEv1 proposal substructure (RFC 2408 §3.4): header
/// (last-substruct, reserved, length) + proposal # + protocol id + SPI size
/// + # transforms + SPI, then the transforms within `length - 8 - spi_size`.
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

    let mut transforms = Vec::new();
    let mut rest = transforms_bytes;
    for _ in 0..num_transforms {
        let (r, ts) = parse_transform(rest, protocol_id == 1)?;
        transforms.extend(ts);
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

/// Parse an IKEv1 SA payload body (after the generic payload header):
/// DOI (4) + Situation (4) + proposal substructures. Returns all proposals.
pub fn parse_v1_sa_body(input: &[u8]) -> IResult<&[u8], Vec<ProposalInternal>> {
    if input.is_empty() {
        return Ok((input, Vec::new()));
    }
    let (input, _doi) = be_u32(input)?;
    let (input, _situation) = be_u32(input)?;
    let mut proposals = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (r, p) = parse_proposal(rest)?;
        proposals.push(p);
        rest = r;
    }
    Ok((rest, proposals))
}

/// Extract the auth method from an IKEv1 SA body (used for `auth_method`).
pub fn extract_v1_auth_method(input: &[u8]) -> Option<String> {
    parse_v1_sa_body(input).ok().and_then(|(_, proposals)| {
        proposals
            .iter()
            .find_map(|p| {
                p.transforms
                    .iter()
                    .find_map(|t| (t.transform_type == "AUTH").then(|| t.name.clone()))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an RFC 2408 IKEv1 SA body: DOI + Situation + one ISAKMP
    /// proposal with one transform, transform-id 1 (PSK), attributes
    /// ENCR=DES(2), HASH=MD5(1), GROUP=2, KEYLEN=64 (all inline TV).
    fn build_v1_sa() -> Vec<u8> {
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&ATTR_ENCR.to_be_bytes());
        attrs.extend_from_slice(&2u16.to_be_bytes());
        attrs.extend_from_slice(&ATTR_HASH.to_be_bytes());
        attrs.extend_from_slice(&1u16.to_be_bytes());
        attrs.extend_from_slice(&ATTR_GROUP.to_be_bytes());
        attrs.extend_from_slice(&2u16.to_be_bytes());
        attrs.extend_from_slice(&ATTR_KEYLEN.to_be_bytes());
        attrs.extend_from_slice(&64u16.to_be_bytes());
        // Transform: last-substruct 0, reserved, length, #1, id 1 (PSK),
        // reserved(2), attrs.
        let mut t = vec![0, 0];
        t.extend_from_slice(&((8 + attrs.len()) as u16).to_be_bytes());
        t.extend_from_slice(&[1, 1, 0, 0]);
        t.extend_from_slice(&attrs);
        // Proposal: last-substruct 0, reserved, length, #1, proto 1
        // (ISAKMP), spi size 0, 1 transform.
        let mut p = vec![0, 0];
        p.extend_from_slice(&((8 + t.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[1, 1, 0, 1]);
        p.extend_from_slice(&t);
        // SA body: DOI 1, Situation 1, proposal.
        let mut body = vec![0, 0, 0, 1, 0, 0, 0, 1];
        body.extend_from_slice(&p);
        body
    }

    #[test]
    fn parses_v1_sa_attributes() {
        let body = build_v1_sa();
        let (_, proposals) = parse_v1_sa_body(&body).unwrap();
        assert_eq!(proposals.len(), 1);
        let proposal = &proposals[0];
        assert_eq!(proposal.num, 1);
        assert_eq!(proposal.protocol, "IKE");
        // ENCR, HASH, GROUP from attributes + AUTH from transform-id.
        assert_eq!(proposal.transforms.len(), 4);
        let encr = &proposal.transforms[0];
        assert_eq!(encr.transform_type, "ENCR");
        assert_eq!(encr.id, 2);
        assert_eq!(encr.name, "DES");
        assert_eq!(encr.keylen, 64);
        let hash = &proposal.transforms[1];
        assert_eq!(hash.transform_type, "INTEG");
        assert_eq!(hash.id, 1);
        assert_eq!(hash.name, "HMAC-MD5-96");
        let group = &proposal.transforms[2];
        assert_eq!(group.transform_type, "DH");
        assert_eq!(group.id, 2);
        assert_eq!(group.name, "MODP-1024");
        let auth = &proposal.transforms[3];
        assert_eq!(auth.transform_type, "AUTH");
        assert_eq!(auth.name, "PSK");
    }

    #[test]
    fn extracts_auth_method() {
        let body = build_v1_sa();
        assert_eq!(extract_v1_auth_method(&body).as_deref(), Some("PSK"));
    }

    #[test]
    fn malformed_attribute_returns_err() {
        // Valid substructure headers but a TLV attribute claiming 10 value
        // bytes with only 2 present.
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&(ATTR_ENCR | 0x8000).to_be_bytes());
        attrs.extend_from_slice(&10u16.to_be_bytes());
        attrs.extend_from_slice(&[0x01, 0x02]);
        let mut t = vec![0, 0];
        t.extend_from_slice(&((8 + attrs.len()) as u16).to_be_bytes());
        t.extend_from_slice(&[1, 1, 0, 0]);
        t.extend_from_slice(&attrs);
        let mut p = vec![0, 0];
        p.extend_from_slice(&((8 + t.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[1, 1, 0, 1]);
        p.extend_from_slice(&t);
        let mut body = vec![0, 0, 0, 1, 0, 0, 0, 1];
        body.extend_from_slice(&p);
        assert!(parse_v1_sa_body(&body).is_err());
    }

    #[test]
    fn empty_body_is_ok() {
        let (_, proposals) = parse_v1_sa_body(&[]).unwrap();
        assert!(proposals.is_empty());
    }
}