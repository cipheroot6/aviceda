//! RFC and NIST SP 800-77 compliance verification tests.
//!
//! Asserts correct security status mappings for cryptographic primitives,
//! Diffie-Hellman groups, hash algorithms, and proposal scoring.

use crate::capture::min_proposal_score;
use crate::parser::ike::{ProposalInternal, TransformInternal};
use crate::parser::transforms::{
    lookup_name, lookup_status, Status, TYPE_DH, TYPE_ENCR, TYPE_INTEG, TYPE_PRF,
};

#[test]
fn test_rfc8247_encryption_transform_ratings() {
    // Deprecated / Broken ciphers (NIST SP 800-131A Rev 2)
    assert_eq!(lookup_name(TYPE_ENCR, 2), "DES");
    assert_eq!(lookup_status(TYPE_ENCR, 2), Status::Critical);

    assert_eq!(lookup_name(TYPE_ENCR, 3), "3DES");
    assert_eq!(lookup_status(TYPE_ENCR, 3), Status::Critical);

    assert_eq!(lookup_name(TYPE_ENCR, 11), "NULL");
    assert_eq!(lookup_status(TYPE_ENCR, 11), Status::Critical);

    // Modern Authenticated Encryption (AEAD)
    assert_eq!(lookup_name(TYPE_ENCR, 18), "AES-GCM-16");
    assert_eq!(lookup_status(TYPE_ENCR, 18), Status::Good);

    assert_eq!(lookup_name(TYPE_ENCR, 28), "CHACHA20-POLY1305");
    assert_eq!(lookup_status(TYPE_ENCR, 28), Status::Good);

    // CBC mode
    assert_eq!(lookup_name(TYPE_ENCR, 12), "AES-CBC");
    assert_eq!(lookup_status(TYPE_ENCR, 12), Status::Ok);
}

#[test]
fn test_rfc8247_diffie_hellman_group_ratings() {
    // Insecure MODP groups (Logjam attack, precomputable discrete logs)
    assert_eq!(lookup_name(TYPE_DH, 1), "MODP-768");
    assert_eq!(lookup_status(TYPE_DH, 1), Status::Critical);

    assert_eq!(lookup_name(TYPE_DH, 2), "MODP-1024");
    assert_eq!(lookup_status(TYPE_DH, 2), Status::Critical);

    // Marginally secure / deprecated
    assert_eq!(lookup_name(TYPE_DH, 5), "MODP-1536");
    assert_eq!(lookup_status(TYPE_DH, 5), Status::Medium);

    // Approved modern groups (NIST SP 800-77 Rev 1 §4.3)
    assert_eq!(lookup_name(TYPE_DH, 14), "MODP-2048");
    assert_eq!(lookup_status(TYPE_DH, 14), Status::Ok);

    assert_eq!(lookup_name(TYPE_DH, 15), "MODP-3072");
    assert_eq!(lookup_status(TYPE_DH, 15), Status::Good);

    assert_eq!(lookup_name(TYPE_DH, 19), "ECP-256");
    assert_eq!(lookup_status(TYPE_DH, 19), Status::Good);

    assert_eq!(lookup_name(TYPE_DH, 20), "ECP-384");
    assert_eq!(lookup_status(TYPE_DH, 20), Status::Good);

    assert_eq!(lookup_name(TYPE_DH, 21), "ECP-521");
    assert_eq!(lookup_status(TYPE_DH, 21), Status::Good);

    assert_eq!(lookup_name(TYPE_DH, 29), "X25519");
    assert_eq!(lookup_status(TYPE_DH, 29), Status::Good);
}

#[test]
fn test_rfc8247_integrity_transform_ratings() {
    // Collision-broken MD5
    assert_eq!(lookup_name(TYPE_INTEG, 1), "HMAC-MD5-96");
    assert_eq!(lookup_status(TYPE_INTEG, 1), Status::Critical);

    // Deprecated SHA-1 (NIST Transition plan)
    assert_eq!(lookup_name(TYPE_INTEG, 2), "HMAC-SHA1-96");
    assert_eq!(lookup_status(TYPE_INTEG, 2), Status::Medium);

    // Approved SHA-2 family
    assert_eq!(lookup_name(TYPE_INTEG, 12), "HMAC-SHA2-256-128");
    assert_eq!(lookup_status(TYPE_INTEG, 12), Status::Good);

    assert_eq!(lookup_name(TYPE_INTEG, 13), "HMAC-SHA2-384-192");
    assert_eq!(lookup_status(TYPE_INTEG, 13), Status::Good);

    assert_eq!(lookup_name(TYPE_INTEG, 14), "HMAC-SHA2-512-256");
    assert_eq!(lookup_status(TYPE_INTEG, 14), Status::Good);
}

#[test]
fn test_prf_transform_ratings() {
    assert_eq!(lookup_name(TYPE_PRF, 1), "PRF-HMAC-MD5");
    assert_eq!(lookup_status(TYPE_PRF, 1), Status::Medium);

    assert_eq!(lookup_name(TYPE_PRF, 2), "PRF-HMAC-SHA1");
    assert_eq!(lookup_status(TYPE_PRF, 2), Status::Medium);

    assert_eq!(lookup_name(TYPE_PRF, 5), "PRF-HMAC-SHA2-256");
    assert_eq!(lookup_status(TYPE_PRF, 5), Status::Good);
}

#[test]
fn test_min_proposal_score_worst_case_dominance() {
    // 1. Proposal with all Good transforms -> score 0.0
    let clean_prop = ProposalInternal {
        num: 1,
        protocol: "IKE".to_string(),
        transforms: vec![
            TransformInternal {
                transform_type: "ENCR".to_string(),
                id: 18, // AES-GCM
                name: "AES-GCM-16".to_string(),
                keylen: 256,
            },
            TransformInternal {
                transform_type: "INTEG".to_string(),
                id: 12, // SHA2-256
                name: "AUTH_HMAC_SHA2_256_128".to_string(),
                keylen: 0,
            },
        ],
    };
    assert_eq!(min_proposal_score(&[clean_prop]), 0.0);

    // 2. Multi-proposal offer containing one weak transform -> score 1.0 (Critical)
    let compromised_prop = ProposalInternal {
        num: 2,
        protocol: "IKE".to_string(),
        transforms: vec![
            TransformInternal {
                transform_type: "ENCR".to_string(),
                id: 2, // DES
                name: "DES".to_string(),
                keylen: 64,
            },
            TransformInternal {
                transform_type: "INTEG".to_string(),
                id: 1, // MD5
                name: "AUTH_HMAC_MD5_96".to_string(),
                keylen: 0,
            },
        ],
    };

    let score = min_proposal_score(&[compromised_prop]);
    assert_eq!(
        score, 1.0,
        "DES proposal must yield maximum critical risk score (1.0)"
    );
}
