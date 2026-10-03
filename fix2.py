with open("vpn_parser/src/capture.rs", "r") as f:
    content = f.read()

import re

# Match the entire function block
pattern = re.compile(r"    fn check_all_timeouts\(&self, now: f64\) -> Vec<PacketOutcome> \{.*?\n    \}", re.DOTALL)

new_fn = """    fn check_all_timeouts(&self, now: f64) -> Vec<PacketOutcome> {
        let mut outcomes = Vec::new();
        if now - self.last_timeout_check.get() < 1.0 {
            return outcomes;
        }
        self.last_timeout_check.set(now);

        let stale_keys: Vec<SessionKey> = self.sessions.iter()
            .filter(|e| now - e.value().last_ts > SESSION_TIMEOUT_SECS)
            .map(|e| e.key().clone())
            .collect();
        for key in stale_keys {
            self.sessions.remove(&key);
        }
        
        while self.sessions.len() > MAX_SESSIONS {
            if let Some(oldest_key) = self.sessions.iter()
                .min_by(|a, b| a.value().last_ts.partial_cmp(&b.value().last_ts).unwrap_or(std::cmp::Ordering::Equal))
                .map(|e| e.key().clone())
            {
                self.sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        
        let old_completed: Vec<SessionKey> = self.recently_completed.iter()
            .filter(|e| now - *e.value() > 10.0)
            .map(|e| e.key().clone())
            .collect();
        for key in old_completed {
            self.recently_completed.remove(&key);
        }

        let timed_out = self.flows.check_timeouts(now);
        for e in timed_out {
            outcomes.push(PacketOutcome::Flow(FlowEvent { state: e.state, reason: e.reason }));
        }
        outcomes
    }"""

content = pattern.sub(new_fn, content)

with open("vpn_parser/src/capture.rs", "w") as f:
    f.write(content)
