import re

with open("vpn_parser/src/capture.rs", "r") as f:
    content = f.read()

content = content.replace("fn check_session_timeouts(&self, now: f64) {", "fn check_all_timeouts(&self, now: f64) -> Vec<PacketOutcome> {\n        let mut outcomes = Vec::new();")

content = content.replace("self.sessions.remove(&oldest_key);\n            } else {\n                break;\n            }\n        }", "self.sessions.remove(&oldest_key);\n            } else {\n                break;\n            }\n        }\n        let timed_out = self.flows.check_timeouts(now);\n        for e in timed_out {\n            outcomes.push(PacketOutcome::Flow(FlowEvent { state: e.state, reason: e.reason }));\n        }\n        outcomes")

content = content.replace("""        let outcome = match ip {
            IpFrame::V4 { src, dst, proto, payload } => {
                let mut src16 = [0u8; 16]; src16[12..16].copy_from_slice(&src);
                let mut dst16 = [0u8; 16]; dst16[12..16].copy_from_slice(&dst);
                self.dispatch(src16, dst16, 4, proto, &payload, ts)
            }
            IpFrame::V6 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 6, proto, &payload, ts)
            }
        };
        let now_ts = if self.live { wall_clock_secs() } else { ts };
        self.check_session_timeouts(now_ts);
        outcome""", """        let mut outcomes = Vec::new();
        let outcome = match ip {
            IpFrame::V4 { src, dst, proto, payload } => {
                let mut src16 = [0u8; 16]; src16[12..16].copy_from_slice(&src);
                let mut dst16 = [0u8; 16]; dst16[12..16].copy_from_slice(&dst);
                self.dispatch(src16, dst16, 4, proto, &payload, ts)
            }
            IpFrame::V6 { src, dst, proto, payload } => {
                self.dispatch(src, dst, 6, proto, &payload, ts)
            }
        };
        if !matches!(outcome, PacketOutcome::None) {
            outcomes.push(outcome);
        }
        let now_ts = if self.live { wall_clock_secs() } else { ts };
        outcomes.extend(self.check_all_timeouts(now_ts));
        if outcomes.is_empty() {
            vec![PacketOutcome::None]
        } else {
            outcomes
        }""")

content = content.replace("""        // Timeout check (live mode uses wall clock; file mode uses pcap ts).
        let now = if self.live { wall_clock_secs() } else { ts };
        let timed_out = self.flows.check_timeouts(now);
        if let Some(e) = timed_out.into_iter().next() {
            return PacketOutcome::Flow(FlowEvent {
                state: e.state,
                reason: e.reason,
            });
        }""", "")

with open("vpn_parser/src/capture.rs", "w") as f:
    f.write(content)

