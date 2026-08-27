package parser

// transforms.go — cipher / integrity / PRF / DH transform ID → name lookup
// tables. These are the canonical reference tables described in plan.md §5.
// Values are treated as an allowlist; unknown IDs resolve to "UNKNOWN".

// Transform types (IKEv2 transform type numbers, RFC 7296 §3.3.2).
const (
	TransformTypeEncryption = 1
	TransformTypePRF        = 2
	TransformTypeIntegrity  = 3
	TransformTypeDHGroup    = 4
	TransformTypeExtendedSeq = 5
)

// encrNames maps ENCR transform IDs → canonical names (IKEv2 IANA + RFC 7427/4868).
var encrNames = map[int]string{
	2:  "DES",               // CRITICAL — 56-bit, broken
	3:  "3DES",              // CRITICAL — deprecated NIST 2023
	5:  "AES-CBC",           // (keylen attr required)
	11: "NULL",              // CRITICAL — no encryption, RFC 2410
	12: "AES-CBC",           // OK (keylen ≥ 128)
	13: "AES-CTR",           // OK
	14: "AES-CCM-8",         // AEAD
	15: "AES-CCM-12",        // AEAD
	16: "AES-CCM-16",        // AEAD
	18: "AES-GCM-16",        // GOOD (keylen attr required)
	19: "AES-GCM-12",        // GOOD
	20: "AES-GCM-8",         // GOOD
	21: "AES-GMAC",          // AEAD, MAC-only
	24: "CAMELLIA-CBC",      // OK
	28: "CHACHA20-POLY1305", // GOOD
}

// integNames maps INTEG transform IDs → canonical names.
var integNames = map[int]string{
	1:  "HMAC-MD5-96",       // HIGH — MD5 broken (RFC 6151)
	2:  "HMAC-SHA1-96",      // MEDIUM — deprecated (NIST 2030)
	5:  "HMAC-SHA2-256-128", // ⚠ kept generic; real ID is 12
	12: "HMAC-SHA2-256-128", // GOOD
	13: "HMAC-SHA2-384-192", // GOOD
	14: "HMAC-SHA2-512-256", // GOOD
	18: "AES-XCBC-96",       // OK
	20: "AES-CMAC-96",       // OK
}

// prfNames maps PRF transform IDs → canonical names.
var prfNames = map[int]string{
	1:  "PRF-HMAC-MD5",       // HIGH
	2:  "PRF-HMAC-SHA1",      // MEDIUM
	3:  "PRF-HMAC-TIGER",     // legacy
	4:  "PRF-AES128-XCBC",    // OK
	5:  "PRF-HMAC-SHA2-256",  // GOOD
	6:  "PRF-HMAC-SHA2-384",  // GOOD
	7:  "PRF-HMAC-SHA2-512",  // GOOD
	8:  "PRF-AES128-CMAC",    // OK
	14: "PRF-HMAC-SHA2-256",  // (alt number, IKEv1)
}

// dhNames maps DH group IDs → canonical names.
var dhNames = map[int]string{
	1:  "MODP-768",    // CRITICAL (RFC 8247 §2.1)
	2:  "MODP-1024",   // CRITICAL (RFC 8247 §2.1)
	5:  "MODP-1536",   // MEDIUM (RFC 8247 §2.1)
	14: "MODP-2048",   // OK
	15: "MODP-3072",   // GOOD
	16: "MODP-4096",   // GOOD
	17: "MODP-6144",   // GOOD
	18: "MODP-8192",   // GOOD
	19: "ECP-256",     // GOOD
	20: "ECP-384",     // GOOD
	21: "ECP-521",     // GOOD
	24: "MODP-2048",   // OK (224-bit subgroup)
	25: "ECP-192",     // OK
	26: "ECP-224",     // OK
	29: "X25519",      // GOOD
}

// resolveTransformType returns the human label for a transform type number.
func transformTypeName(t int) string {
	switch t {
	case TransformTypeEncryption:
		return "ENCR"
	case TransformTypePRF:
		return "PRF"
	case TransformTypeIntegrity:
		return "INTEG"
	case TransformTypeDHGroup:
		return "DH"
	default:
		return "OTHER"
	}
}

// lookupName resolves a transform ID given its type to a canonical name.
func lookupName(t, id int) string {
	switch t {
	case TransformTypeEncryption:
		if n, ok := encrNames[id]; ok {
			return n
		}
	case TransformTypeIntegrity:
		if n, ok := integNames[id]; ok {
			return n
		}
	case TransformTypePRF:
		if n, ok := prfNames[id]; ok {
			return n
		}
	case TransformTypeDHGroup:
		if n, ok := dhNames[id]; ok {
			return n
		}
	}
	return "UNKNOWN"
}
