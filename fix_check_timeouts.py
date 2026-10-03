with open("vpn_parser/src/capture.rs", "r") as f:
    lines = f.readlines()

new_lines = []
in_fn = False
for line in lines:
    if line.startswith("    fn check_all_timeouts"):
        in_fn = True
        new_lines.append(line)
        continue
    if in_fn and line.startswith("    }"):
        in_fn = False
        new_lines.append("""
        let timed_out = self.flows.check_timeouts(now);
        for e in timed_out {
            outcomes.push(PacketOutcome::Flow(FlowEvent { state: e.state, reason: e.reason }));
        }
        outcomes
    }
""")
        continue
    if in_fn:
        if line.strip() == "return;":
            new_lines.append("            return outcomes;\n")
        elif "let timed_out = " in line or "outcomes.push" in line or "outcomes\n" == line or line.strip() == "outcomes":
            continue
        else:
            new_lines.append(line)
    else:
        new_lines.append(line)

with open("vpn_parser/src/capture.rs", "w") as f:
    f.writelines(new_lines)
