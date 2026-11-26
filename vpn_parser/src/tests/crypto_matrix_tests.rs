//! Cryptographic matrix and multi-proposal downgrade evaluation tests.
//!
//! Asserts RFC 8247 crypto profile compliance, AEAD vs non-AEAD transform rules,
//! and multi-proposal attack surface calculation.

use crate::capture::min_proposal_score;
use crate::parser::ike::{ProposalInternal, TransformInternal};
use crate::parser::transforms::{
    lookup_name, lookup_status, transform_type_name, Status, TYPE_DH, TYPE_ENCR, TYPE_INTEG,
    TYPE_PRF,
};

#[test]
fn test_transform_type_names() {
    assert_eq!(transform_type_name(TYPE_ENCR), "ENCR");
    assert_eq!(transform_type_name(TYPE_PRF), "PRF");
    assert_eq!(transform_type_name(TYPE_INTEG), "INTEG");
    assert_eq!(transform_type_name(TYPE_DH), "DH");
    assert_eq!(transform_type_name(5), "OTHER");
    assert_eq!(transform_type_name(255), "OTHER");
}

#[test]
fn test_crypto_matrix_multi_proposal_clean() {
    // Both Proposal 1 (AES-GCM-256) and Proposal 2 (AES-GCM-128) are Good
    let p1 = ProposalInternal {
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
                transform_type: "PRF".to_string(),
                id: 5, // PRF_HMAC_SHA2_256
                name: "PRF-HMAC-SHA2-256".to_string(),
                keylen: 0,
            },
        ],
    };

    let p2 = ProposalInternal {
        num: 2,
        protocol: "IKE".to_string(),
        transforms: vec![
            TransformInternal {
                transform_type: "ENCR".to_string(),
                id: 18, // AES-GCM
                name: "AES-GCM-16".to_string(),
                keylen: 128,
            },
            TransformInternal {
                transform_type: "PRF".to_string(),
                id: 5, // PRF_HMAC_SHA2_256
                name: "PRF-HMAC-SHA2-256".to_string(),
                keylen: 0,
            },
        ],
    };

    assert_eq!(
        min_proposal_score(&[p1, p2]),
        0.0,
        "Clean AEAD proposals must yield 0.0 risk score"
    );
}

#[test]
fn test_crypto_matrix_downgrade_proposal_detection() {
    // Proposal 1 is secure (AES-GCM-256), but Proposal 2 includes 3DES (Critical)
    let p1 = ProposalInternal {
        num: 1,
        protocol: "IKE".to_string(),
        transforms: vec![TransformInternal {
            transform_type: "ENCR".to_string(),
            id: 18,
            name: "AES-GCM-16".to_string(),
            keylen: 256,
        }],
    };

    let p2 = ProposalInternal {
        num: 2,
        protocol: "IKE".to_string(),
        transforms: vec![TransformInternal {
            transform_type: "ENCR".to_string(),
            id: 3, // 3DES
            name: "3DES".to_string(),
            keylen: 168,
        }],
    };

    // Worst proposal score must be 1.0 (Critical)
    assert_eq!(
        min_proposal_score(&[p1, p2]),
        1.0,
        "A weak proposal inside a multi-proposal offer represents a downgrade surface"
    );
}

#[test]
fn test_status_scoring_scale() {
    assert_eq!(Status::Good.score(), 0.0);
    assert_eq!(Status::Ok.score(), 0.15);
    assert_eq!(Status::Medium.score(), 0.45);
    assert_eq!(Status::Critical.score(), 1.0);
    assert_eq!(Status::Unknown.score(), 0.0);
}

#[test]
fn test_status_labels() {
    assert_eq!(Status::Good.label(), "GOOD");
    assert_eq!(Status::Ok.label(), "OK");
    assert_eq!(Status::Medium.label(), "MEDIUM");
    assert_eq!(Status::Critical.label(), "CRITICAL");
    assert_eq!(Status::Unknown.label(), "UNKNOWN");
}

#[test]
fn test_unknown_transforms_safe_defaults() {
    assert_eq!(lookup_name(TYPE_ENCR, 999), "UNKNOWN");
    assert_eq!(lookup_status(TYPE_ENCR, 999), Status::Unknown);

    assert_eq!(lookup_name(TYPE_DH, 888), "UNKNOWN");
    assert_eq!(lookup_status(TYPE_DH, 888), Status::Unknown);

    assert_eq!(lookup_name(TYPE_INTEG, 777), "UNKNOWN");
    assert_eq!(lookup_status(TYPE_INTEG, 777), Status::Unknown);

    assert_eq!(lookup_name(TYPE_PRF, 666), "UNKNOWN");
    assert_eq!(lookup_status(TYPE_PRF, 666), Status::Unknown);
}
