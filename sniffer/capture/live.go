package capture

import (
	"log"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"vpn-analyser/sniffer/parser"
)

// BPF filter targets exactly the traffic the analyzer cares about:
//   - UDP/500  (standard IKE)
//   - UDP/4500 (IKE over NAT-T)
//   - protocol 50 (ESP)
const ikeBPFFilter = "udp port 500 or udp port 4500 or proto 50"

// FromLive captures IKE traffic from a live NIC using a BPF filter and pushes
// one parser.IKEEvent per completed exchange onto the provided channel.
//
// TODO(phase1): wire the decoded UDP/ESP payloads into the v1/v2 walkers and
// emit completed exchanges. The capture handle + decode loop is live.
func FromLive(iface string, out chan<- *parser.IKEEvent) error {
	handle, err := pcap.OpenLive(iface, 65536, true, pcap.BlockForever)
	if err != nil {
		return err
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(ikeBPFFilter); err != nil {
		return err
	}

	log.Printf("[live] capturing on %s with filter %q", iface, ikeBPFFilter)

	packetSource := gopacket.NewPacketSource(handle, layers.LinkTypeEthernet)
	for pkt := range packetSource.Packets() {
		// TODO(phase1): dispatch pkt -> walker -> out
		_ = pkt
	}
	return nil
}
