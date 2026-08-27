// Package ipc sends parsed IKE events from the sniffer to the FastAPI backend
// over a Unix domain socket as newline-delimited JSON.
//
// plan.md §2: Go → FastAPI via Unix socket, JSON events.
package ipc

import (
	"bufio"
	"log"
	"net"
	"time"

	"vpn-analyser/sniffer/parser"
)

// DialAndSend connects to the backend Unix socket and streams each event as a
// single JSON line. Reconnects with a small backoff if the socket is not yet up.
func DialAndSend(socketPath string, events <-chan *parser.IKEEvent) error {
	var conn net.Conn
	var err error

	for {
		conn, err = net.Dial("unix", socketPath)
		if err == nil {
			break
		}
		log.Printf("[ipc] backend socket %s not reachable (%v); retrying in 1s", socketPath, err)
		time.Sleep(1 * time.Second)
	}
	defer conn.Close()

	w := bufio.NewWriter(conn)
	for ev := range events {
		b, err := ev.MarshalJSON()
		if err != nil {
			log.Printf("[ipc] marshal error: %v", err)
			continue
		}
		b = append(b, '\n')
		if _, err := w.Write(b); err != nil {
			return err
		}
		w.Flush()
	}
	return nil
}
