with open("vpn_parser/src/parser/esp.rs", "r") as f:
    content = f.read()

content = content.replace("""    pub fn record_packet(
        &self,
        key: FlowKey,
        flow_id: String,
        ip_version: u8,
        size: u32,
        ts: f64,
        seq: u32,
        is_outbound: bool,
        timestamp: String,
    ) -> Option<EmittedFlow> {
        let spi = key.spi;
        let mut entry = self.flows.entry(key.clone()).or_insert_with(|| {""", """    pub fn record_packet(
        &self,
        key: FlowKey,
        flow_id: String,
        ip_version: u8,
        size: u32,
        ts: f64,
        seq: u32,
        is_outbound: bool,
        timestamp: String,
    ) -> Option<EmittedFlow> {
        if !self.flows.contains_key(&key) && self.flows.len() >= 10_000 {
            return None; // Prevent memory DoS from unbounded flow creation
        }
        let spi = key.spi;
        let mut entry = self.flows.entry(key.clone()).or_insert_with(|| {""")

with open("vpn_parser/src/parser/esp.rs", "w") as f:
    f.write(content)
