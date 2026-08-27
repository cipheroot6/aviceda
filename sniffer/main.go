// main.go — VPN Analyser Go Sniffer entry point.
//
// CLI flags:
//   --live <iface>   capture IKE traffic live from a NIC
//   --pcap <file>    read IKE traffic from a .pcap file (offline)
//   --socket <path>  Unix socket path to send parsed JSON to FastAPI (default /tmp/vpn-analyser.sock)
//   --dump           print parsed sessions to stdout instead of sending over IPC
//
// The sniffer captures UDP/500, UDP/4500 (NAT-T) and ESP (proto 50),
// dissects IKEv1 / IKEv2 handshakes at the byte level, and emits one
// JSON event per completed exchange to the FastAPI backend.
package main

import (
	"flag"
	"fmt"
	"log"

	"vpn-analyser/sniffer/capture"
	"vpn-analyser/sniffer/ipc"
	"vpn-analyser/sniffer/parser"
)

func main() {
	liveIface := flag.String("live", "", "live NIC to capture IKE traffic from (e.g. eth0)")
	pcapFile := flag.String("pcap", "", "pcap file to read IKE traffic from")
	socketPath := flag.String("socket", "/tmp/vpn-analyser.sock", "Unix socket path for IPC to FastAPI")
	dump := flag.Bool("dump", false, "print parsed sessions to stdout instead of IPC")
	flag.Parse()

	if *liveIface == "" && *pcapFile == "" {
		log.Fatal("must specify one of --live <iface> or --pcap <file>")
	}

	// Event channel: parser/capture layer pushes completed IKE sessions here.
	events := make(chan *parser.IKEEvent, 1024)

	go func() {
		var err error
		switch {
		case *pcapFile != "":
			err = capture.FromPcap(*pcapFile, events)
		case *liveIface != "":
			err = capture.FromLive(*liveIface, events)
		}
		if err != nil {
			log.Fatalf("capture error: %v", err)
		}
		close(events)
	}()

	if *dump {
		for ev := range events {
			b, err := ev.MarshalJSON()
			if err != nil {
				log.Printf("marshal error: %v", err)
				continue
			}
			fmt.Println(string(b))
		}
		return
	}

	if err := ipc.DialAndSend(*socketPath, events); err != nil {
		log.Fatalf("ipc error: %v", err)
	}
}
