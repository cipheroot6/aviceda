with open("vpn_parser/src/capture.rs", "r") as f:
    content = f.read()

content = content.replace("""        // The DashMap entry (and its RefMut) must be dropped before any
        // `self.sessions.remove/remove_*` call below, otherwise re-acquiring the
        // shard lock deadlocks. All accumulation is scoped to this block.
        {
            let mut entry = self.sessions.entry(key.clone()).or_insert_with(|| {""", """        // The DashMap entry (and its RefMut) must be dropped before any
        // `self.sessions.remove/remove_*` call below, otherwise re-acquiring the
        // shard lock deadlocks. All accumulation is scoped to this block.
        {
            if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_SESSIONS {
                return PacketOutcome::None; // Prevent memory DoS from unbounded IKE session creation
            }
            let mut entry = self.sessions.entry(key.clone()).or_insert_with(|| {""")

with open("vpn_parser/src/capture.rs", "w") as f:
    f.write(content)
