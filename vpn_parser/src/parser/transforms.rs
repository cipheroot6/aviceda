//! Transform ID → name + security status lookup tables.
//!
//! These are the canonical reference tables from plan.md §5, mirroring the
//! deleted Go sniffer's `sniffer/parser/transforms.go`. Values are treated as
//! an allowlist; unknown IDs resolve to "UNKNOWN" / status `Unknown`.

/// Transform type numbers (IKEv2 transform type, RFC 7296 §3.3.2).
pub const TYPE_ENCR: u8 = 1;
pub const TYPE_PRF: u8 = 2;
pub const TYPE_INTEG: u8 = 3;
pub const TYPE_DH: u8 = 4;

/// Security status classification for a transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    Ok,
    Medium,
    Critical,
    Unknown,
}

impl Status {
    /// Numeric score used by `min_proposal_score` (plan.md §6.1 feature 20).
    /// CRITICAL=1.0, HIGH=0.75, MEDIUM=0.45, LOW=0.15, GOOD=0.0.
    pub fn score(self) -> f64 {
        match self {
            Status::Critical => 1.0,
            Status::Medium => 0.45,
            Status::Ok => 0.15,
            Status::Good => 0.0,
            Status::Unknown => 0.0,
        }
    }

    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Status::Good => "GOOD",
            Status::Ok => "OK",
            Status::Medium => "MEDIUM",
            Status::Critical => "CRITICAL",
            Status::Unknown => "UNKNOWN",
        }
    }
}

/// Encryption (ENCR) transform ID → (name, status).
fn encr(id: u16) -> (&'static str, Status) {
    match id {
        2 => ("DES", Status::Critical),
        3 => ("3DES", Status::Critical),
        5 => ("AES-CBC", Status::Ok),
        11 => ("NULL", Status::Critical),
        12 => ("AES-CBC", Status::Ok),
        13 => ("AES-CTR", Status::Ok),
        14 => ("AES-CCM-8", Status::Good),
        15 => ("AES-CCM-12", Status::Good),
        16 => ("AES-CCM-16", Status::Good),
        18 => ("AES-GCM-16", Status::Good),
        19 => ("AES-GCM-12", Status::Good),
        20 => ("AES-GCM-8", Status::Good),
        21 => ("AES-GMAC", Status::Good),
        24 => ("CAMELLIA-CBC", Status::Ok),
        28 => ("CHACHA20-POLY1305", Status::Good),
        _ => ("UNKNOWN", Status::Unknown),
    }
}

/// Integrity (INTEG) transform ID → (name, status).
fn integ(id: u16) -> (&'static str, Status) {
    match id {
        1 => ("HMAC-MD5-96", Status::Critical),
        2 => ("HMAC-SHA1-96", Status::Medium),
        5 => ("HMAC-SHA2-256-128", Status::Good),
        12 => ("HMAC-SHA2-256-128", Status::Good),
        13 => ("HMAC-SHA2-384-192", Status::Good),
        14 => ("HMAC-SHA2-512-256", Status::Good),
        18 => ("AES-XCBC-96", Status::Ok),
        20 => ("AES-CMAC-96", Status::Ok),
        _ => ("UNKNOWN", Status::Unknown),
    }
}

/// PRF transform ID → (name, status).
fn prf(id: u16) -> (&'static str, Status) {
    match id {
        1 => ("PRF-HMAC-MD5", Status::Medium),
        2 => ("PRF-HMAC-SHA1", Status::Medium),
        3 => ("PRF-HMAC-TIGER", Status::Medium),
        4 => ("PRF-AES128-XCBC", Status::Ok),
        5 => ("PRF-HMAC-SHA2-256", Status::Good),
        6 => ("PRF-HMAC-SHA2-384", Status::Good),
        7 => ("PRF-HMAC-SHA2-512", Status::Good),
        8 => ("PRF-AES128-CMAC", Status::Ok),
        14 => ("PRF-HMAC-SHA2-256", Status::Good),
        _ => ("UNKNOWN", Status::Unknown),
    }
}

/// DH group ID → (name, status).
fn dh(id: u16) -> (&'static str, Status) {
    match id {
        1 => ("MODP-768", Status::Critical),
        2 => ("MODP-1024", Status::Critical),
        5 => ("MODP-1536", Status::Medium),
        14 => ("MODP-2048", Status::Ok),
        15 => ("MODP-3072", Status::Good),
        16 => ("MODP-4096", Status::Good),
        17 => ("MODP-6144", Status::Good),
        18 => ("MODP-8192", Status::Good),
        19 => ("ECP-256", Status::Good),
        20 => ("ECP-384", Status::Good),
        21 => ("ECP-521", Status::Good),
        24 => ("MODP-2048", Status::Ok),
        25 => ("ECP-192", Status::Ok),
        26 => ("ECP-224", Status::Ok),
        29 => ("X25519", Status::Good),
        _ => ("UNKNOWN", Status::Unknown),
    }
}

/// Human label for a transform type number.
pub fn transform_type_name(t: u8) -> &'static str {
    match t {
        TYPE_ENCR => "ENCR",
        TYPE_PRF => "PRF",
        TYPE_INTEG => "INTEG",
        TYPE_DH => "DH",
        _ => "OTHER",
    }
}

/// Resolve a transform ID given its type to a canonical name.
pub fn lookup_name(t: u8, id: u16) -> &'static str {
    match t {
        TYPE_ENCR => encr(id).0,
        TYPE_INTEG => integ(id).0,
        TYPE_PRF => prf(id).0,
        TYPE_DH => dh(id).0,
        _ => "UNKNOWN",
    }
}

/// Resolve the security status of a transform ID given its type.
pub fn lookup_status(t: u8, id: u16) -> Status {
    match t {
        TYPE_ENCR => encr(id).1,
        TYPE_INTEG => integ(id).1,
        TYPE_PRF => prf(id).1,
        TYPE_DH => dh(id).1,
        _ => Status::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encr_names_and_status() {
        assert_eq!(lookup_name(TYPE_ENCR, 2), "DES");
        assert_eq!(lookup_status(TYPE_ENCR, 2), Status::Critical);
        assert_eq!(lookup_name(TYPE_ENCR, 12), "AES-CBC");
        assert_eq!(lookup_status(TYPE_ENCR, 12), Status::Ok);
        assert_eq!(lookup_name(TYPE_ENCR, 18), "AES-GCM-16");
        assert_eq!(lookup_status(TYPE_ENCR, 18), Status::Good);
        assert_eq!(lookup_name(TYPE_ENCR, 28), "CHACHA20-POLY1305");
    }

    #[test]
    fn integ_names_and_status() {
        assert_eq!(lookup_name(TYPE_INTEG, 1), "HMAC-MD5-96");
        assert_eq!(lookup_status(TYPE_INTEG, 1), Status::Critical);
        assert_eq!(lookup_name(TYPE_INTEG, 12), "HMAC-SHA2-256-128");
        assert_eq!(lookup_status(TYPE_INTEG, 12), Status::Good);
    }

    #[test]
    fn dh_names_and_status() {
        assert_eq!(lookup_name(TYPE_DH, 1), "MODP-768");
        assert_eq!(lookup_status(TYPE_DH, 1), Status::Critical);
        assert_eq!(lookup_name(TYPE_DH, 14), "MODP-2048");
        assert_eq!(lookup_status(TYPE_DH, 14), Status::Ok);
        assert_eq!(lookup_name(TYPE_DH, 29), "X25519");
        assert_eq!(lookup_status(TYPE_DH, 29), Status::Good);
    }

    #[test]
    fn unknown_ids_resolve_to_unknown() {
        assert_eq!(lookup_name(TYPE_ENCR, 999), "UNKNOWN");
        assert_eq!(lookup_status(TYPE_ENCR, 999), Status::Unknown);
        assert_eq!(lookup_name(99, 1), "UNKNOWN");
        assert_eq!(transform_type_name(99), "OTHER");
    }

    #[test]
    fn status_scores() {
        assert_eq!(Status::Critical.score(), 1.0);
        assert_eq!(Status::Medium.score(), 0.45);
        assert_eq!(Status::Ok.score(), 0.15);
        assert_eq!(Status::Good.score(), 0.0);
    }
}
