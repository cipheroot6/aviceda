"""Generate the demo pcap set (plan_rust.md §7) with hand-crafted IKE packets.

Emits classic pcap (linktype 1 = Ethernet) with zero-copy-struct byte packing,
stdlib only — no scapy dependency. Byte layouts match RFC 7296 (IKEv2) and
RFC 2408/2409 (IKEv1) so tshark renders the SA structures cleanly.

Files:
    s1_gold_voip.pcap        IKEv2 SA_INIT + CREATE_CHILD_SA, AES-256-GCM (18)
                             PRF-SHA2-256 (5), DH-19, then 20ms VoIP ESP flow.
                             Expect: SAFE, zero rule hits.
    s2_aggressive_des_md5.pcap  IKEv1 Aggressive (exch 4), proposal with
                             transform-id 1 (PSK) + attrs ENCR=DES(2)
                             HASH=MD5(1) GROUP=2 KEYLEN=64.
                             Expect: R01-R05 (+ R09/R10/R11 aux hits).

All checksums are computed so tshark reports a clean capture.
"""

from __future__ import annotations

import struct
from pathlib import Path

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"

# Ethernet MACs (veth-left initiator, veth-right responder).
MAC_L = bytes.fromhex("001122334455")
MAC_R = bytes.fromhex("66778899aabb")

# IPs (topology: 10.0.0.1 <-> 10.0.0.2).
IP_L = "10.0.0.1"
IP_R = "10.0.0.2"

IKEV1 = 0x10
IKEV2 = 0x20
EXCH_V2_SA_INIT = 34
EXCH_V2_CHILD = 36
EXCH_V1_AGGRESSIVE = 4
FLAG_INITIATOR = 0x08
FLAG_RESPONDER = 0x20

PAYLOAD_SA = 33
PAYLOAD_KE = 34
PAYLOAD_NONCE = 40
TYPE_ENCR = 1
TYPE_PRF = 2
TYPE_DH = 4


def ip_checksum(header: bytes) -> int:
    """RFC 1071 checksum over an IPv4 header in two-octet units."""
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header)//2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    """Build a 20-byte IPv4 header + payload, checksum computed."""
    s = bytes(map(int, src.split(".")))
    d = bytes(map(int, dst.split(".")))
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, total_len, ident, 0x4000, 64, proto, 0, s, d,
    )
    csum = ip_checksum(hdr)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0x00, total_len, ident, 0x4000, 64, proto, csum, s, d) + payload


def eth(src_mac: bytes, dst_mac: bytes, payload: bytes) -> bytes:
    return dst_mac + src_mac + b"\x08\x00" + payload


def udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    """UDP datagram; checksum 0 is legal for IPv4."""
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def ike_header(
    initiator_spi: bytes,
    responder_spi: bytes,
    next_payload: int,
    version: int,
    exchange: int,
    flags: int,
    msg_id: int,
    body: bytes,
) -> bytes:
    length = 28 + len(body)
    return (
        initiator_spi
        + responder_spi
        + bytes([next_payload, version, exchange, flags])
        + struct.pack("!I", msg_id)
        + struct.pack("!I", length)
        + body
    )


def v2_transform(ttype: int, ttype_id: int, keylen: int | None = None) -> bytes:
    """IKEv2 transform substructure (RFC 7296 §3.3.2): last-sub(1) reserved(1)
    length(2) type(1) reserved(1) id(2) [+ keylen attr TLV]. Length = 8 + attrs."""
    body = struct.pack("!BBH", ttype, 0, ttype_id)
    if keylen is not None:
        body += struct.pack("!HHH", 0x800E, 2, keylen)  # A-bit set: type 14 TLV
    return b"\x03\x00" + struct.pack("!H", 4 + len(body)) + body


def v2_sa_payload(next_payload: int, proposals: list[bytes]) -> bytes:
    """IKEv2 SA payload: generic header + proposal substructures."""
    body = b"".join(proposals)
    length = 4 + len(body)
    return bytes([next_payload, 0]) + struct.pack("!H", length) + body


def v2_proposal(num: int, protocol: int, transforms: list[bytes]) -> bytes:
    """IKEv2 proposal substructure (RFC 7296 §3.3.1): last-sub(1) reserved(1)
    length(2) num(1) proto(1) spi-size(1) #transforms(1) + transforms."""
    n = len(transforms)
    patched = b"".join(
        (b"\x03" if i == n - 1 else b"\x00") + t[1:] for i, t in enumerate(transforms)
    )
    length = 8 + len(patched)
    return (
        b"\x02\x00"
        + struct.pack("!H", length)
        + struct.pack("!BBBB", num, protocol, 0, n)
        + patched
    )


def v2_ke_payload(next_payload: int, group: int, data: bytes) -> bytes:
    """IKEv2 KE payload (RFC 7296 §3.4): generic header + DH group num(2)
    + reserved(2) + key exchange data."""
    body = struct.pack("!HH", group, 0) + data
    return bytes([next_payload, 0]) + struct.pack("!H", 4 + len(body)) + body


def v2_nonce_payload(data: bytes) -> bytes:
    return bytes([0, 0]) + struct.pack("!H", 4 + len(data)) + data


def esp_packet(spi: int, seq: int, payload_len: int = 160) -> bytes:
    """Ethernet + IPv4/50 + ESP header + payload."""
    esp = struct.pack("!II", spi, seq) + bytes(payload_len)
    return eth(MAC_L, MAC_R, ipv4(IP_L, IP_R, 50, esp, ident=0x0100 + (seq % 0x100)))


def v1_transform(num: int, transform_id: int, attrs: list[tuple[int, int]]) -> bytes:
    """IKEv1 transform substructure (RFC 2408 §3.5): last-sub(1) reserved(1)
    length(2) #(1) id(1) reserved(2) + inline TV attributes."""
    body = b"".join(struct.pack("!HH", attr_type, value) for attr_type, value in attrs)
    length = 8 + len(body)
    return (
        b"\x80\x00"
        + struct.pack("!H", length)
        + struct.pack("!BBH", num, transform_id, 0)
        + body
    )


def v1_proposal(num: int, protocol: int, transforms: list[bytes]) -> bytes:
    """IKEv1 proposal substructure (RFC 2408 §3.4): last(1) reserved(1)
    length(2) num(1) proto(1) spi-size(1) #transforms(1) + transforms."""
    body = b"".join(transforms)
    length = 8 + len(body)
    return (
        b"\x80\x00"
        + struct.pack("!H", length)
        + struct.pack("!BBBB", num, protocol, 0, len(transforms))
        + body
    )


def v1_sa_payload(next_payload: int, proposals: list[bytes]) -> bytes:
    """IKEv1 SA payload: generic header + DOI(4) + Situation(4) + proposals."""
    body = struct.pack("!II", 1, 1) + b"".join(proposals)
    length = 4 + len(body)
    return bytes([next_payload, 0]) + struct.pack("!H", length) + body


def v1_generic_payload(next_payload: int, body: bytes) -> bytes:
    length = 4 + len(body)
    return bytes([next_payload, 0]) + struct.pack("!H", length) + body


def pcap_global() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def pcap_packet(ts_sec: int, ts_usec: int, data: bytes) -> bytes:
    return struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data)) + data


def write_pcap(name: str, packets: list[tuple[int, int, bytes]]) -> None:
    path = TESTDATA / name
    with path.open("wb") as f:
        f.write(pcap_global())
        for ts_sec, ts_usec, data in packets:
            f.write(pcap_packet(ts_sec, ts_usec, data))
    print(f"wrote {path} ({len(packets)} packets)")


def build_s1() -> list[tuple[int, int, bytes]]:
    """IKEv2 gold: SA_INIT + CREATE_CHILD_SA (AES-256-GCM/PRF-SHA2-256/DH-19), VoIP ESP."""
    ispi = bytes.fromhex("0A0B0C0D0E0F1011")
    rspi = bytes.fromhex("2021222324252627")

    ike_proposal = v2_proposal(
        1,
        1,
        [
            v2_transform(TYPE_ENCR, 18, keylen=256),
            v2_transform(TYPE_PRF, 5),
            v2_transform(TYPE_DH, 19),
        ],
    )
    ike_sa = v2_sa_payload(PAYLOAD_KE, [ike_proposal])
    ike_msg_body = ike_sa + v2_ke_payload(PAYLOAD_NONCE, 19, bytes(32)) + v2_nonce_payload(b"\xAA" * 16)

    child_proposal = v2_proposal(
        1, 3, [v2_transform(TYPE_ENCR, 18, keylen=256), v2_transform(TYPE_DH, 19)]
    )
    child_sa = v2_sa_payload(PAYLOAD_KE, [child_proposal])
    child_msg_body = child_sa + v2_ke_payload(0, 19, bytes(32))

    t0 = 1_700_000_000
    pkts: list[tuple[int, int, bytes]] = []

    def add(offset_ms: int, frame: bytes) -> None:
        pkts.append((t0 + offset_ms // 1000, (offset_ms % 1000) * 1000, frame))

    add(0, eth(MAC_L, MAC_R, ipv4(IP_L, IP_R, 17, udp(500, 500, ike_header(ispi, bytes(8), PAYLOAD_SA, IKEV2, EXCH_V2_SA_INIT, FLAG_INITIATOR, 0, ike_msg_body)), ident=0x0001)))
    add(10, eth(MAC_R, MAC_L, ipv4(IP_R, IP_L, 17, udp(500, 500, ike_header(ispi, rspi, PAYLOAD_SA, IKEV2, EXCH_V2_SA_INIT, FLAG_RESPONDER, 0, ike_msg_body)), ident=0x0201)))
    add(20, eth(MAC_L, MAC_R, ipv4(IP_L, IP_R, 17, udp(500, 500, ike_header(ispi, rspi, PAYLOAD_SA, IKEV2, EXCH_V2_CHILD, FLAG_INITIATOR, 1, child_msg_body)), ident=0x0301)))
    add(30, eth(MAC_R, MAC_L, ipv4(IP_R, IP_L, 17, udp(500, 500, ike_header(ispi, rspi, PAYLOAD_SA, IKEV2, EXCH_V2_CHILD, FLAG_RESPONDER, 1, child_msg_body)), ident=0x0401)))

    # VoIP: 60 outbound + 20 inbound ESP packets, 20 ms cadence, 160 B payloads.
    for i in range(60):
        add(50 + i * 20, esp_packet(spi=0xA1A2A3A4, seq=i + 1))
    for i in range(20):
        add(
            60 + i * 20,
            eth(MAC_R, MAC_L, ipv4(IP_R, IP_L, 50, struct.pack("!II", 0xB1B2B3B4, i + 1) + bytes(160), ident=0x0501 + i)),
        )
    return pkts


def build_s2() -> list[tuple[int, int, bytes]]:
    """IKEv1 Aggressive DES/MD5/DH-2/PSK (RFC 2408 substructure format)."""
    ispi = bytes.fromhex("0102030405060708")
    rspi = bytes.fromhex("1112131415161718")
    # For ISAKMP (proto id 1) the transform-id IS the auth method (1 = PSK);
    # remaining proposals: ENCR=DES(2), HASH=MD5(1), GROUP=MODP-1024(2), KEYLEN=64.
    transform = v1_transform(1, 1, [(1, 2), (2, 1), (4, 2), (11, 64)])
    proposal = v1_proposal(1, 1, [transform])
    sa = v1_sa_payload(4, [proposal])  # next = KE
    ke = v1_generic_payload(10, bytes(16))  # next = Nonce
    nonce = v1_generic_payload(5, b"\xBB" * 16)  # next = ID
    ident = v1_generic_payload(8, bytes([1, 0, 0, 0]) + bytes([10, 0, 0, 1]))  # ID_IPV4_ADDR, next = Hash
    hash_payload = v1_generic_payload(0, b"\xCC" * 16)
    body = sa + ke + nonce + ident + hash_payload

    t0 = 1_700_000_100
    req = ike_header(ispi, bytes(8), 1, IKEV1, EXCH_V1_AGGRESSIVE, FLAG_INITIATOR, 0, body)
    resp = ike_header(ispi, rspi, 1, IKEV1, EXCH_V1_AGGRESSIVE, FLAG_RESPONDER, 0, body)
    return [
        (t0, 0, eth(MAC_L, MAC_R, ipv4(IP_L, IP_R, 17, udp(500, 500, req), ident=0x1001))),
        (t0 + 10, 0, eth(MAC_R, MAC_L, ipv4(IP_R, IP_L, 17, udp(500, 500, resp), ident=0x1101))),
    ]


def build_s3() -> list[tuple[int, int, bytes]]:
    # s3: IKEv2 NULL Encryption -> Hits R06
    ispi = bytes.fromhex("0202020405060708")
    t1 = v2_transform(1, 11)  # ENCR_NULL
    t2 = v2_transform(2, 2)   # PRF
    t3 = v2_transform(3, 2)   # INTEG
    t4 = v2_transform(4, 2)   # DH
    proposal = v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = v2_sa_payload(34, [proposal])
    ke = v2_ke_payload(40, 2, bytes(64))
    nonce = v2_nonce_payload(b"\xAA" * 16)
    
    body = sa + ke + nonce
    req = ike_header(ispi, bytes(8), 0, IKEV2, EXCH_V2_SA_INIT, FLAG_INITIATOR, 0, body)
    frame = eth(MAC_L, MAC_R, ipv4(IP_L, "10.0.0.51", 17, udp(500, 500, req), 0x2001))
    
    return [(0, 0, frame)]

def build_s4() -> list[tuple[int, int, bytes]]:
    # s4: IKEv2 Weak DH (Group 5) & SHA1 -> Hits R07, R08
    ispi = bytes.fromhex("0404040405060708")
    t1 = v2_transform(1, 12, 128)
    t2 = v2_transform(2, 2)
    t3 = v2_transform(3, 2)
    t4 = v2_transform(4, 5) # DH Group 5
    proposal = v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = v2_sa_payload(34, [proposal])
    ke = v2_ke_payload(40, 5, bytes(192))
    nonce = v2_nonce_payload(b"\xDD" * 16)
    
    body = sa + ke + nonce
    req = ike_header(ispi, bytes(8), 0, IKEV2, EXCH_V2_SA_INIT, FLAG_INITIATOR, 0, body)
    frame = eth(MAC_L, MAC_R, ipv4(IP_L, "10.0.0.53", 17, udp(500, 500, req), 0x4001))
    
    return [(0, 0, frame)]

def build_s5() -> list[tuple[int, int, bytes]]:
    # s5: IKEv2 Retransmission Flood -> Hits R12, Model A Anomaly
    ispi = bytes.fromhex("0303030405060708")
    t1 = v2_transform(1, 20, 256)
    t2 = v2_transform(2, 5)
    t3 = v2_transform(4, 19)
    proposal = v2_proposal(1, 1, [t1, t2, t3])
    sa = v2_sa_payload(34, [proposal])
    ke = v2_ke_payload(40, 19, bytes(32))
    nonce = v2_nonce_payload(b"\xCC" * 16)
    
    body = sa + ke + nonce
    req = ike_header(ispi, bytes(8), 0, IKEV2, EXCH_V2_SA_INIT, FLAG_INITIATOR, 0, body)
    
    packets = []
    for i in range(15):
        frame = eth(MAC_L, MAC_R, ipv4(IP_L, "10.0.0.52", 17, udp(500, 500, req), 0x3000 + i))
        # 10ms spacing
        packets.append((0, i * 10000, frame))
        
    return packets

def build_s6() -> list[tuple[int, int, bytes]]:
    # s6: IKEv1 Main Mode -> Hits R17
    ispi = bytes.fromhex("0505050505060708")
    transform = v1_transform(1, 1, [(1, 7), (2, 2), (4, 2), (11, 128)]) # AES, SHA1, DH2
    proposal = v1_proposal(1, 1, [transform])
    sa = v1_sa_payload(0, [proposal]) # Next = 0 (none)
    
    body = sa
    req = ike_header(ispi, bytes(8), 1, IKEV1, 2, FLAG_INITIATOR, 0, body) # Exch 2 = Main Mode
    frame = eth(MAC_L, MAC_R, ipv4(IP_L, "10.0.0.54", 17, udp(500, 500, req), 0x5001))
    
    return [(0, 0, frame)]

def build_s7() -> list[tuple[int, int, bytes]]:
    # s7: IKEv2 Vendor ID Exposure -> Hits R18
    ispi = bytes.fromhex("0606060605060708")
    # Vendor ID payload (43). Next payload = 0.
    vendor_id_payload = bytes([0, 0]) + struct.pack("!H", 4 + 16) + b"Cisco-IOS-15.4.1"
    
    req = ike_header(ispi, bytes(8), 43, IKEV2, EXCH_V2_SA_INIT, FLAG_INITIATOR, 0, vendor_id_payload)
    frame = eth(MAC_L, MAC_R, ipv4(IP_L, "10.0.0.55", 17, udp(500, 500, req), 0x6001))
    
    return [(0, 0, frame)]

def main() -> None:
    TESTDATA.mkdir(exist_ok=True)
    write_pcap("s1_gold_voip.pcap", build_s1())
    write_pcap("s2_aggressive_des_md5.pcap", build_s2())
    write_pcap("s3_null_encryption.pcap", build_s3())
    write_pcap("s4_weak_dh_sha1.pcap", build_s4())
    write_pcap("s5_retransmit_flood.pcap", build_s5())
    write_pcap("s6_ikev1_main_mode.pcap", build_s6())
    write_pcap("s7_vendor_id_exposure.pcap", build_s7())

if __name__ == "__main__":
    main()