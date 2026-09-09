import re

with open("rules/ruleset.py", "r") as f:
    content = f.read()

helpers = """def _has_strong_encr(session: dict[str, Any]) -> bool:
    \"\"\"Check if at least one proposal has a strong encryption transform.\"\"\"
    weak_encr = {"DES", "3DES", "NULL"}
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "ENCR"]
        if transforms and all(t.get("name", "") not in weak_encr for t in transforms):
            return True
    return False

def _has_strong_integ(session: dict[str, Any], weak_patterns: list[str]) -> bool:
    \"\"\"Check if at least one proposal has an integrity transform not matching weak patterns.\"\"\"
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "INTEG"]
        if transforms and all(not any(p in t.get("name", "") for p in weak_patterns) for t in transforms):
            return True
    return False

def _has_strong_dh(session: dict[str, Any], weak_names: list[str]) -> bool:
    \"\"\"Check if at least one proposal has a DH group not in the weak set.\"\"\"
    for prop in session.get("proposals", []) or []:
        transforms = [t for t in (prop.get("transforms", []) or []) if t.get("type") == "DH"]
        if transforms and all(t.get("name", "") not in weak_names for t in transforms):
            return True
    return False

"""

# Insert helpers after _integ_names
target = "def _integ_names(session: dict[str, Any]) -> list[str]:\n    \"\"\"Collect INTEG transform names offered across all proposals.\"\"\"\n    names: list[str] = []\n    for prop in session.get(\"proposals\", []) or []:\n        for transform in prop.get(\"transforms\", []) or []:\n            if transform.get(\"type\") == \"INTEG\":\n                names.append(transform.get(\"name\", \"\"))\n    return names\n\n\n"
content = content.replace(target, target + helpers)

content = content.replace(
    'def r02_des_3des(session: dict[str, Any]) -> dict[str, Any] | None:\n    weak = [n for n in _encr_names(session) if n in ("DES", "3DES")]',
    'def r02_des_3des(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_encr(session): return None\n    weak = [n for n in _encr_names(session) if n in ("DES", "3DES")]'
)
content = content.replace(
    'def r03_md5_integrity(session: dict[str, Any]) -> dict[str, Any] | None:\n    weak = [n for n in _integ_names(session) if "MD5" in n]',
    'def r03_md5_integrity(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_integ(session, ["MD5"]): return None\n    weak = [n for n in _integ_names(session) if "MD5" in n]'
)
content = content.replace(
    'def r04_dh_group_1_2(session: dict[str, Any]) -> dict[str, Any] | None:\n    weak = [n for n in _dh_names(session) if n in ("MODP-768", "MODP-1024", "Group 1", "Group 2")]',
    'def r04_dh_group_1_2(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_dh(session, ["MODP-768", "MODP-1024", "Group 1", "Group 2"]): return None\n    weak = [n for n in _dh_names(session) if n in ("MODP-768", "MODP-1024", "Group 1", "Group 2")]'
)
content = content.replace(
    'def r06_null_encryption(session: dict[str, Any]) -> dict[str, Any] | None:\n    if "NULL" in _encr_names(session):',
    'def r06_null_encryption(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_encr(session): return None\n    if "NULL" in _encr_names(session):'
)
content = content.replace(
    'def r07_sha1_integrity(session: dict[str, Any]) -> dict[str, Any] | None:\n    weak = [n for n in _integ_names(session) if "SHA1" in n or "SHA-1" in n]',
    'def r07_sha1_integrity(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_integ(session, ["SHA1", "SHA-1"]): return None\n    weak = [n for n in _integ_names(session) if "SHA1" in n or "SHA-1" in n]'
)
content = content.replace(
    'def r08_dh_group_5(session: dict[str, Any]) -> dict[str, Any] | None:\n    weak = [n for n in _dh_names(session) if n in ("MODP-1536", "Group 5")]',
    'def r08_dh_group_5(session: dict[str, Any]) -> dict[str, Any] | None:\n    if _has_strong_dh(session, ["MODP-1536", "Group 5"]): return None\n    weak = [n for n in _dh_names(session) if n in ("MODP-1536", "Group 5")]'
)

# M8
content = content.replace('"IKEv1 Main Mode with PSK exposes identity"', '"IKEv1 Main Mode with PSK requires IP-based identity lookup"')

# M9
content = content.replace('id_payload = str(session.get("id_payload", ""))', 'id_payload = session.get("id_payload") or ""')

with open("rules/ruleset.py", "w") as f:
    f.write(content)
