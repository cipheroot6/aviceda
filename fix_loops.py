import re

with open("vpn_parser/src/capture.rs", "r") as f:
    content = f.read()

content = content.replace("""                match processor.process_frame(packet.data, ts) {
                    PacketOutcome::IKE(s) => sessions.push(s),
                    PacketOutcome::Flow(f) => flows.push(f),
                    PacketOutcome::None => {}
                }""", """                for outcome in processor.process_frame(packet.data, ts) {
                    match outcome {
                        PacketOutcome::IKE(s) => sessions.push(s),
                        PacketOutcome::Flow(f) => flows.push(f),
                        PacketOutcome::None => {}
                    }
                }""")

content = content.replace("""        match processor.process_frame(packet.data, ts) {
            PacketOutcome::IKE(s) => sessions.push(s),
            PacketOutcome::Flow(f) => flows.push(f),
            PacketOutcome::None => {}
        }""", """        for outcome in processor.process_frame(packet.data, ts) {
            match outcome {
                PacketOutcome::IKE(s) => sessions.push(s),
                PacketOutcome::Flow(f) => flows.push(f),
                PacketOutcome::None => {}
            }
        }""")

# Fix tests
content = content.replace("let outcome = proc.process_frame", "let outcomes = proc.process_frame")
content = content.replace("assert!(matches!(outcome, PacketOutcome::None));", "assert!(outcomes.len() == 1 && matches!(outcomes[0], PacketOutcome::None));")
content = content.replace("assert!(matches!(outcome, PacketOutcome::IKE(_)));", "assert!(outcomes.iter().any(|o| matches!(o, PacketOutcome::IKE(_))));")

with open("vpn_parser/src/capture.rs", "w") as f:
    f.write(content)
