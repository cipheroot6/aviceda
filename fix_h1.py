import re

# 1. Modify vpn_parser/src/parser/esp.rs
with open("vpn_parser/src/parser/esp.rs", "r") as f:
    esp_content = f.read()

esp_content = esp_content.replace(
"""pub struct FlowKey {
    pub spi: u32,
    pub src_ip: String,
    pub dst_ip: String,
}""",
"""pub struct FlowKey {
    pub spi: u32,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
}"""
)

esp_content = esp_content.replace(
"""        let src_ip = key.src_ip.clone();
        let dst_ip = key.dst_ip.clone();
        let mut entry = self.flows.entry(key).or_insert_with(|| {
            FlowState::new(flow_id, spi, src_ip, dst_ip, ip_version, ts)
        });""",
"""        let mut entry = self.flows.entry(key.clone()).or_insert_with(|| {
            let src_str = crate::format_ip(key.src_ip, ip_version);
            let dst_str = crate::format_ip(key.dst_ip, ip_version);
            FlowState::new(flow_id, spi, src_str, dst_str, ip_version, ts)
        });"""
)

# Test fixes in esp.rs
esp_content = esp_content.replace(
"""    fn key(spi: u32) -> FlowKey {
        FlowKey {
            spi,
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "10.0.0.2".to_string(),
        }
    }""",
"""    fn key(spi: u32) -> FlowKey {
        let mut src = [0u8; 16]; src[12..16].copy_from_slice(&[10, 0, 0, 1]);
        let mut dst = [0u8; 16]; dst[12..16].copy_from_slice(&[10, 0, 0, 2]);
        FlowKey {
            spi,
            src_ip: src,
            dst_ip: dst,
        }
    }"""
)

with open("vpn_parser/src/parser/esp.rs", "w") as f:
    f.write(esp_content)


# 2. Modify vpn_parser/src/capture.rs
with open("vpn_parser/src/capture.rs", "r") as f:
    cap = f.read()

cap = cap.replace(
"""enum IpFrame {
    V4 {
        src: String,
        dst: String,
        proto: u8,
        payload: Vec<u8>,
    },
    V6 {
        src: String,
        dst: String,
        proto: u8,
        payload: Vec<u8>,
    },
}""",
"""enum IpFrame {
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        payload: Vec<u8>,
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        proto: u8,
        payload: Vec<u8>,
    },
}"""
)

cap = cap.replace(
"""    let src = format!(
        "{}.{}.{}.{}",
        packet[12], packet[13], packet[14], packet[15]
    );
    let dst = format!(
        "{}.{}.{}.{}",
        packet[16], packet[17], packet[18], packet[19]
    );
    Some(IpFrame::V4 {
        src,
        dst,
        proto,
        payload: packet[ihl..].to_vec(),
    })""",
"""    let mut src = [0u8; 4];
    src.copy_from_slice(&packet[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&packet[16..20]);
    Some(IpFrame::V4 {
        src,
        dst,
        proto,
        payload: packet[ihl..].to_vec(),
    })"""
)

cap = cap.replace(
"""    let src = format_ipv6(&packet[8..24]);
    let dst = format_ipv6(&packet[24..40]);

    Some(IpFrame::V6 {
        src,
        dst,
        proto: next_header,
        payload: packet[offset..].to_vec(),
    })""",
"""    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);

    Some(IpFrame::V6 {
        src,
        dst,
        proto: next_header,
        payload: packet[offset..].to_vec(),
    })"""
)

cap = cap.replace(
"""    fn dispatch(
        &self,
        src: String,
        dst: String,
        ip_version: u8,
        proto: u8,
        payload: &[u8],
        ts: f64,
    ) -> PacketOutcome {""",
"""    fn dispatch(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        proto: u8,
        payload: &[u8],
        ts: f64,
    ) -> PacketOutcome {"""
)

cap = cap.replace(
"""    fn process_udp(
        &self,
        src: String,
        dst: String,
        ip_version: u8,
        udp_segment: &[u8],
        ts: f64,
    ) -> PacketOutcome {""",
"""    fn process_udp(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        udp_segment: &[u8],
        ts: f64,
    ) -> PacketOutcome {"""
)

cap = cap.replace(
"""    fn process_esp(
        &self,
        src: String,
        dst: String,
        ip_version: u8,
        payload: &[u8],
        ts: f64,
        is_ah: bool,
    ) -> PacketOutcome {""",
"""    fn process_esp(
        &self,
        src: [u8; 16],
        dst: [u8; 16],
        ip_version: u8,
        payload: &[u8],
        ts: f64,
        is_ah: bool,
    ) -> PacketOutcome {"""
)

# Fix process_frame ip matching
cap = cap.replace(
"""        let outcome = match ip {
            IpFrame::V4 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 4, proto, &payload, ts)
            }
            IpFrame::V6 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 6, proto, &payload, ts)
            }
        };""",
"""        let outcome = match ip {
            IpFrame::V4 { src, dst, proto, payload } => {
                let mut src16 = [0u8; 16]; src16[12..16].copy_from_slice(&src);
                let mut dst16 = [0u8; 16]; dst16[12..16].copy_from_slice(&dst);
                self.dispatch(src16, dst16, 4, proto, &payload, ts)
            }
            IpFrame::V6 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 6, proto, &payload, ts)
            }
        };"""
)

# Fix process_esp FlowKey
cap = cap.replace(
"""        let key = FlowKey {
            spi,
            src_ip: src.clone(),
            dst_ip: dst.clone(),
        };
        let flow_id = Uuid::new_v4().to_string();
        let is_outbound = true; // src is the flow's src by construction""",
"""        let key = FlowKey {
            spi,
            src_ip: src,
            dst_ip: dst,
        };
        let flow_id = Uuid::new_v4().to_string();
        let is_outbound = true;"""
)


# Fix process_udp SessionState creation
cap = cap.replace(
"""                    &header,
                    ip_version,
                    ts,
                    src.clone(),
                    dst.clone(),""",
"""                    &header,
                    ip_version,
                    ts,
                    crate::format_ip(src, ip_version),
                    crate::format_ip(dst, ip_version),"""
)

with open("vpn_parser/src/capture.rs", "w") as f:
    f.write(cap)

# 3. Add format_ip helper to vpn_parser/src/lib.rs
with open("vpn_parser/src/lib.rs", "r") as f:
    lib_content = f.read()

if "pub(crate) fn format_ip" not in lib_content:
    lib_content += """
pub(crate) fn format_ip(bytes: [u8; 16], version: u8) -> String {
    if version == 4 {
        format!("{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15])
    } else {
        let groups: Vec<String> = bytes
            .chunks(2)
            .map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]])))
            .collect();
        groups.join(":")
    }
}
"""
    with open("vpn_parser/src/lib.rs", "w") as f:
        f.write(lib_content)

print("H1 fix applied.")
