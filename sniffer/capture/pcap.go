package capture

import (
	"log"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"vpn-analyser/sniffer/parser"
)

// FromPcap reads IKE traffic from an offline .pcap file (gopacket offline
// reader) and pushes one parser.IKEEvent per completed exchange onto the
// provided channel.
//
// TODO(phase1): dispatch decoded UDP/ESP payloads into the v1/v2 walkers and
// emit completed exchanges. The offline reader + decode loop is live.
func FromPcap(path string, out chan<- *parser.IKEEvent) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	reader, err := pcapgo.NewReader(f)
	if err != nil {
		return err
	}

	source := gopacket.NewPacketSource(reader, reader.LinkType())
	log.Printf("[pcap] reading %s (linktype %v)", path, reader.LinkType())

	for pkt := range source.Packets() {
		// TODO(phase1): filter IKE (UDP 500/4500, ESP proto 50), dispatch to walker
		_ = pkt
	}
	return nil
}
