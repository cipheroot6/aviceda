"""Rule set — deterministic security rules (plan_rust.md §4.2).

Each rule is a pure function taking the session dict (from ``session.to_dict()``)
and returning a hit dict or ``None``. Severity weights follow the aggregator scale:
CRITICAL=1.0, HIGH=0.75, MEDIUM=0.45, LOW=0.15, INFO=0.0.
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


from typing import Any, Callable

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 1.0,
    "HIGH": 0.75,
    "MEDIUM": 0.45,
    "LOW": 0.15,
    "INFO": 0.0,
}

RuleFn = Callable[[dict[str, Any]], dict[str, Any] | None]


def _hit(rule_id: str, severity: str, description: str, evidence: str, reference: str, remediation: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "reference": reference,
        "remediation": remediation,
    }


def _encr_names(session: dict[str, Any]) -> list[str]:
    """Collect ENCR transform names from the selected proposal (or all if none selected)."""
    names: list[str] = []
    props = [session["selected_proposal"]] if "selected_proposal" in session else (session.get("proposals", []) or [])
    for prop in props:
        for transform in prop.get("transforms", []) or []:
            if transform.get("type") == "ENCR":
                names.append(transform.get("name", ""))
    return names


def _dh_names(session: dict[str, Any]) -> list[str]:
    names: list[str] = []
    props = [session["selected_proposal"]] if "selected_proposal" in session else (session.get("proposals", []) or [])
    for prop in props:
        for transform in prop.get("transforms", []) or []:
            if transform.get("type") == "DH":
                names.append(transform.get("name", ""))
    return names


def _integ_names(session: dict[str, Any]) -> list[str]:
    names: list[str] = []
    props = [session["selected_proposal"]] if "selected_proposal" in session else (session.get("proposals", []) or [])
    for prop in props:
        for transform in prop.get("transforms", []) or []:
            if transform.get("type") == "INTEG":
                names.append(transform.get("name", ""))
    return names


def _has_strong_encr(session: dict[str, Any]) -> bool:
    """Check if at least one proposal has a strong encryption transform."""
    weak_encr = {"DES", "3DES", "NULL"}
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "ENCR"]
        if transforms and all(t.get("name", "") not in weak_encr for t in transforms):
            return True
    return False


def _has_strong_integ(session: dict[str, Any], weak_patterns: list[str]) -> bool:
    """Check if at least one proposal has an integrity transform not matching weak patterns."""
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "INTEG"]
        if transforms and all(not any(p in t.get("name", "") for p in weak_patterns) for t in transforms):
            return True
    return False


def _has_strong_dh(session: dict[str, Any], weak_names: list[str]) -> bool:
    """Check if at least one proposal has a DH group not in the weak set."""
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "DH"]
        if transforms and all(t.get("name", "") not in weak_names for t in transforms):
            return True
    return False


def r01_ikev1_in_use(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("ike_version") == 1:
        return _hit("R01", "HIGH", "IKEv1 in use", f"ike_version=1", "RFC 9395", "Migrate to IKEv2")
    return None


def r02_des_3des(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_encr(session): return None
    weak = [n for n in _encr_names(session) if n in ("DES", "3DES")]
    if weak:
        return _hit("R02", "CRITICAL", "DES or 3DES encryption", f"encr={weak}", "NIST SP 800-131A rev2", "Use AES-256-GCM")
    return None


def r03_md5_integrity(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_integ(session, ["MD5"]): return None
    weak = [n for n in _integ_names(session) if "MD5" in n]
    if weak:
        return _hit("R03", "HIGH", "MD5 integrity algorithm", f"integ={weak}", "RFC 6151", "Use HMAC-SHA2")
    return None


def r04_dh_group_1_2(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_dh(session, ["MODP-768", "MODP-1024", "Group 1", "Group 2"]): return None
    weak = [n for n in _dh_names(session) if n in ("MODP-768", "MODP-1024", "Group 1", "Group 2")]
    if weak:
        return _hit("R04", "CRITICAL", "DH Group 1 or 2 (768/1024-bit MODP)", f"dh={weak}", "RFC 8247 §2.1", "Use DH-14 or ECP groups")
    return None


def r05_aggressive_mode(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("aggressive_mode"):
        return _hit("R05", "CRITICAL", "IKEv1 Aggressive Mode", f"exchange_type={session.get('exchange_type')}, ike_version={session.get('ike_version')}", "RFC 2409 — identity exposed before authentication", "Disable aggressive mode; migrate to IKEv2 IKE_SA_INIT")
    return None


def r06_null_encryption(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_encr(session): return None
    if "NULL" in _encr_names(session):
        return _hit("R06", "CRITICAL", "NULL encryption", "encr=NULL", "RFC 2410", "Enable authenticated encryption")
    return None


def r07_sha1_integrity(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_integ(session, ["SHA1", "SHA-1"]): return None
    weak = [n for n in _integ_names(session) if "SHA1" in n or "SHA-1" in n]
    if weak:
        return _hit("R07", "MEDIUM", "SHA-1 integrity", f"integ={weak}", "NIST deprecated 2030", "Use SHA-256 or stronger")
    return None


def r08_dh_group_5(session: dict[str, Any]) -> dict[str, Any] | None:
    if _has_strong_dh(session, ["MODP-1536", "Group 5"]): return None
    weak = [n for n in _dh_names(session) if n in ("MODP-1536", "Group 5")]
    if weak:
        return _hit("R08", "MEDIUM", "DH Group 5 (1536-bit MODP)", f"dh={weak}", "RFC 8247 §2.1", "Use DH-14 or ECP groups")
    return None


def r09_missing_pfs(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("pfs_enabled") is False:
        return _hit("R09", "MEDIUM", "Missing PFS in Phase 2 / CREATE_CHILD_SA", "pfs_enabled=False", "NIST SP 800-77 rev1", "Enable Perfect Forward Secrecy")
    return None


def r10_psk_without_pfs(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("auth_method") in ("PSK", "Pre-Shared Key") and session.get("pfs_enabled") is False:
        return _hit("R10", "HIGH", "PSK authentication without PFS", "auth_method=PSK, pfs_enabled=False", "Key compromise propagation", "Enable PFS with PSK auth")
    return None


def r11_weak_proposal_present(session: dict[str, Any]) -> dict[str, Any] | None:
    weak = [n for n in _encr_names(session) if n in ("DES", "3DES", "NULL")]
    if weak:
        return _hit("R11", "HIGH", "Weak proposal present even if not selected", f"weak_encr={weak}", "Downgrade attack surface", "Remove weak proposals from the offer")
    return None


def r12_retransmit_flood(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("retransmit_count", 0) > 5:
        return _hit("R12", "HIGH", "Retransmit flood >5 in 2s", f"retransmit_count={session.get('retransmit_count')}", "DoS / replay indicator", "Rate-limit retransmits")
    return None


def r13_ike_sa_lifetime(session: dict[str, Any]) -> dict[str, Any] | None:
    lifetime = session.get("sa_lifetime_seconds")
    if lifetime is not None and lifetime > 86400:
        return _hit("R13", "MEDIUM", "IKE SA lifetime > 86400s", f"sa_lifetime_seconds={lifetime}", "NIST SP 800-77 rev1 §4.4", "Reduce IKE SA lifetime")
    return None


def r17_ikev1_main_mode_psk(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("ike_version") == 1 and session.get("auth_method") in ("PSK", "Pre-Shared Key") and session.get("aggressive_mode"):
        return _hit("R17", "CRITICAL", "IKEv1 Aggressive Mode with PSK exposes identity in plaintext", "ike_version=1, auth_method=PSK, aggressive_mode=True", "RFC 2409", "Use Main Mode or migrate to IKEv2")
    return None


def r18_vendor_id_fingerprint(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("vendor_ids"):
        return _hit("R18", "INFO", "Vendor ID payload reveals implementation fingerprint", f"vendor_ids={len(session.get('vendor_ids', []))}", "Reconnaissance enablement", "Omit vendor IDs where possible")
    return None


def r20_ike_sa_lifetime_missing(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("sa_lifetime_seconds") is None:
        return _hit("R20", "HIGH", "IKE SA lifetime missing / unlimited", "sa_lifetime_seconds=None", "NIST SP 800-77 rev1", "Set an explicit SA lifetime")
    return None


def r14_child_sa_lifetime(session: dict[str, Any]) -> dict[str, Any] | None:
    lifetime = session.get("child_sa_lifetime_seconds")
    if lifetime is not None and lifetime > 3600:
        return _hit("R14", "MEDIUM", "Child SA lifetime > 3600s", f"child_sa_lifetime_seconds={lifetime}", "NIST SP 800-77 rev1 §4.4", "Reduce Child SA lifetime")
    return None


def r15_esp_anti_replay_disabled(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("esp_anti_replay_disabled"):
        return _hit("R15", "HIGH", "ESP anti-replay disabled (seq delta=0 for >3 consecutive packets)", "esp_anti_replay_disabled=True", "RFC 4303 §3.3", "Enable ESP anti-replay protection")
    return None


def r16_transport_mode_gateway(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("vpn_mode") == "TRANSPORT" and session.get("is_gateway_to_gateway"):
        return _hit("R16", "MEDIUM", "Transport mode on gateway-to-gateway", "vpn_mode=TRANSPORT", "RFC 4301 §4.1", "Use Tunnel mode for gateway-to-gateway IPsec")
    return None


def r19_id_payload_leaks(session: dict[str, Any]) -> dict[str, Any] | None:
    id_payload = session.get("id_payload") or ""
    if "@" in id_payload or "://" in id_payload or ".local" in id_payload:
        return _hit("R19", "MEDIUM", "ID payload leaks sensitive FQDN or email address", "id_payload_leak=True", "Metadata exposure", "Use generic or opaque identifiers")
    return None


def r21_ipv6_selectors(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("ip_version") == 6 and not session.get("rfc4301_compliant_selectors", True):
        return _hit("R21", "MEDIUM", "IPv6 IPsec without RFC 4301-compliant selectors", "rfc4301_compliant_selectors=False", "RFC 4301 §4.4", "Configure RFC 4301-compliant traffic selectors")
    return None


def r22_ikev2_fragmentation(session: dict[str, Any]) -> dict[str, Any] | None:
    if session.get("ike_version") == 2 and session.get("fragmentation_negotiated") is False:
        return _hit("R22", "LOW", "IKEv2 fragmentation not negotiated", "fragmentation_negotiated=False", "RFC 7383", "Enable IKEv2 fragmentation")
    return None


RULES: list[RuleFn] = [
    r01_ikev1_in_use,
    r02_des_3des,
    r03_md5_integrity,
    r04_dh_group_1_2,
    r05_aggressive_mode,
    r06_null_encryption,
    r07_sha1_integrity,
    r08_dh_group_5,
    r09_missing_pfs,
    r10_psk_without_pfs,
    r11_weak_proposal_present,
    r12_retransmit_flood,
    r13_ike_sa_lifetime,
    r14_child_sa_lifetime,
    r15_esp_anti_replay_disabled,
    r16_transport_mode_gateway,
    r17_ikev1_main_mode_psk,
    r18_vendor_id_fingerprint,
    r19_id_payload_leaks,
    r20_ike_sa_lifetime_missing,
    r21_ipv6_selectors,
    r22_ikev2_fragmentation,
]
